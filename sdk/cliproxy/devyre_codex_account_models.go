package cliproxy

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/codexaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// devyre: the models OpenAI offers each Codex account, asked of OpenAI with the
// account's own credential (internal/codexaccountmodels has the why). A lookup
// asks every Codex OAuth credential at once, one lookup at a time:
//
//   - when a Codex client asks for its model list (/v1/models?client_version=),
//     for that client's version; the list waits for credentials that have no
//     answer for it yet, and stale answers are refreshed behind it;
//   - when a request names a model no credential serves: it waits for a running
//     lookup, or starts one unless one ended within devyreCodexModelsRetryGap;
//   - once at start.
//
// A credential whose lookup fails keeps what it had. What changed is registered
// again at once, so routing and the model lists follow without a restart.
const (
	// devyreCodexModelsFetchTimeout bounds one credential's lookup.
	devyreCodexModelsFetchTimeout = 15 * time.Second
	// devyreCodexModelsWait is the longest a model list or a request waits.
	devyreCodexModelsWait = 10 * time.Second
	// devyreCodexModelsTTL is how long an answer stands before it is refreshed.
	devyreCodexModelsTTL = 15 * time.Minute
	// devyreCodexModelsRetryGap spaces the lookups an unknown model starts.
	devyreCodexModelsRetryGap = time.Minute
	// devyreCodexModelsPendingGap spaces them instead while a credential has no
	// answer in this launch (Pending), as devyreClaudeModelsPendingGap does.
	devyreCodexModelsPendingGap = 10 * time.Second
	// devyreCodexModelsWorkers bounds the credentials asked at once.
	devyreCodexModelsWorkers = 4
)

// devyreCodexModelsFetcher is the Codex executor's lookup
// (executor.CodexExecutor.DevyreFetchAccountModels).
type devyreCodexModelsFetcher interface {
	DevyreFetchAccountModels(ctx context.Context, auth *coreauth.Auth, clientVersion string) ([]byte, error)
}

type devyreCodexModelLearner struct {
	s     *Service
	store *codexaccountmodels.Store
	now   func() time.Time
	// fetch asks OpenAI for one credential (the executor's; tests replace it).
	fetch func(ctx context.Context, auth *coreauth.Auth, clientVersion string) ([]byte, error)
	// credentials lists the Codex OAuth credentials (tests replace it).
	credentials func() []*coreauth.Auth
	// register registers a credential's models again (tests replace it).
	register func(auth *coreauth.Auth)

	mu sync.Mutex
	// version is the newest Codex client version asked for.
	version string
	// running is closed when the running lookup ends; nil when none runs.
	running chan struct{}
	// runningVersion is the version the running lookup asks for.
	runningVersion string
	// lastEnded is when the last lookup that asked a credential ended.
	lastEnded time.Time
	// failedAt is when each credential's last lookup failed.
	failedAt map[string]time.Time
	// forbidden follows the credentials whose list has been forbidden from their first lookup on.
	forbidden *devyreForbiddenLookups
	// heldUntil is, by credential, the end of the read hold its lookups last said they wait for.
	heldUntil map[string]time.Time
}

func newDevyreCodexModelLearner(s *Service) *devyreCodexModelLearner {
	l := &devyreCodexModelLearner{
		s:         s,
		store:     codexaccountmodels.Default(),
		now:       time.Now,
		version:   codexaccountmodels.FloorClientVersion,
		failedAt:  make(map[string]time.Time),
		forbidden: newDevyreForbiddenLookups(),
		heldUntil: make(map[string]time.Time),
	}
	l.fetch = l.executorFetch
	l.credentials = l.serviceCredentials
	l.register = func(auth *coreauth.Auth) {
		if l.s != nil {
			l.s.refreshModelRegistrationForAuth(auth)
		}
	}
	return l
}

// devyreStartCodexAccountModels installs the learner for the request paths and
// asks OpenAI once for the credentials loaded at start.
func (s *Service) devyreStartCodexAccountModels() {
	if s == nil || s.coreManager == nil {
		return
	}
	learner := newDevyreCodexModelLearner(s)
	codexaccountmodels.SetLearner(learner)
	go learner.Ensure(context.Background(), "")
}

// devyreWithAccountCodexModels makes a Codex OAuth credential's models the ones
// OpenAI lists for its account, once OpenAI has answered: the plan's catalog
// models OpenAI lists (with the catalog's description), the router's own image
// models (registry.WithCodexBuiltins: served through the image tool, never in
// OpenAI's Codex list), and every model OpenAI lists that the catalog lacks.
//
// The catalog's plan tiers are a third party's guess at what a plan offers,
// and are wrong for some accounts: in November 2026 its free tier listed
// gpt-6.1-terra, which OpenAI refuses for a free account ("The 'gpt-6.1-terra'
// model is not supported when using Codex with a ChatGPT account."), so Codex
// offered it, and every turn on it failed. Before OpenAI has answered, or when
// its answer lists nothing, the catalog stands.
func devyreWithAccountCodexModels(authID string, models []*ModelInfo) []*ModelInfo {
	learned, ok := codexaccountmodels.Default().Get(authID)
	if !ok || len(learned.Entries) == 0 {
		return models
	}
	listed := make(map[string]struct{}, len(learned.Entries))
	for _, slug := range learned.Slugs() {
		listed[strings.ToLower(slug)] = struct{}{}
	}
	builtin := make(map[string]struct{})
	for _, model := range registry.WithCodexBuiltins(nil) {
		if model != nil {
			builtin[strings.ToLower(model.ID)] = struct{}{}
		}
	}
	kept := make([]*ModelInfo, 0, len(models)+len(learned.Entries))
	have := make(map[string]struct{}, len(models))
	for _, model := range models {
		if model == nil {
			continue
		}
		key := strings.ToLower(model.ID)
		_, onList := listed[key]
		_, isBuiltin := builtin[key]
		if !onList && !isBuiltin {
			continue
		}
		have[key] = struct{}{}
		kept = append(kept, model)
	}
	models = kept
	for _, info := range codexaccountmodels.ModelInfos(learned) {
		key := strings.ToLower(info.ID)
		if _, dup := have[key]; dup {
			continue
		}
		have[key] = struct{}{}
		models = append(models, info)
	}
	return models
}

func (l *devyreCodexModelLearner) Ensure(ctx context.Context, clientVersion string) {
	version := l.noteVersion(clientVersion)
	credentials := l.credentials()
	if len(credentials) == 0 {
		return
	}
	now := l.now()
	missing, stale := false, false
	for _, auth := range credentials {
		learned, ok := l.store.Get(auth.ID)
		switch {
		case !ok || codexaccountmodels.CompareVersions(learned.ClientVersion, version) < 0:
			// No answer in this launch is asked again soon (Pending).
			gap := devyreCodexModelsRetryGap
			if !ok {
				gap = devyreCodexModelsPendingGap
			}
			if !l.recentlyFailed(auth.ID, now, gap) {
				missing = true
			}
		case now.Sub(learned.At) >= devyreCodexModelsTTL:
			stale = true
		}
	}
	if !missing && !stale {
		return
	}
	done := l.start(version)
	if missing {
		l.wait(ctx, done)
	}
}

func (l *devyreCodexModelLearner) Resolve(ctx context.Context, model string) bool {
	credentials := l.credentials()
	if strings.TrimSpace(model) == "" || len(credentials) == 0 {
		return false
	}
	l.mu.Lock()
	version := l.version
	l.mu.Unlock()
	// While a credential has no answer in this launch, the lookup is due sooner.
	gap := devyreCodexModelsRetryGap
	if l.unanswered(credentials, version) {
		gap = devyreCodexModelsPendingGap
	}
	l.mu.Lock()
	done := l.running
	recent := !l.lastEnded.IsZero() && l.now().Sub(l.lastEnded) < gap
	l.mu.Unlock()
	if done == nil {
		if recent {
			return false
		}
		done = l.start(version)
	}
	return l.wait(ctx, done)
}

// noteVersion keeps the newest client version named and returns it.
func (l *devyreCodexModelLearner) noteVersion(clientVersion string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	clientVersion = strings.TrimSpace(clientVersion)
	if codexaccountmodels.ValidVersion(clientVersion) && codexaccountmodels.CompareVersions(clientVersion, l.version) > 0 {
		l.version = clientVersion
	}
	return l.version
}

func (l *devyreCodexModelLearner) recentlyFailed(authID string, now time.Time, gap time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	at, ok := l.failedAt[authID]
	return ok && now.Sub(at) < gap
}

// unanswered reports whether one of credentials has no answer in this launch
// for a client of version (any answer, for an empty one).
func (l *devyreCodexModelLearner) unanswered(credentials []*coreauth.Auth, version string) bool {
	for _, auth := range credentials {
		learned, ok := l.store.Get(auth.ID)
		if !ok {
			return true
		}
		if codexaccountmodels.ValidVersion(version) && codexaccountmodels.CompareVersions(learned.ClientVersion, version) < 0 {
			return true
		}
	}
	return false
}

// Pending reports whether an enabled credential has no answer from OpenAI in
// this launch for a Codex client of clientVersion (codexaccountmodels.Pending),
// and how soon a lookup is asked again.
func (l *devyreCodexModelLearner) Pending(clientVersion string) (bool, time.Duration) {
	if !l.unanswered(l.credentials(), strings.TrimSpace(clientVersion)) {
		return false, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.running != nil || l.lastEnded.IsZero() {
		return true, time.Second
	}
	return true, max(devyreCodexModelsPendingGap-l.now().Sub(l.lastEnded), time.Second)
}

// start begins a lookup for version unless one already runs for it or a newer
// one, and returns the channel closed when the lookup that serves it ends.
func (l *devyreCodexModelLearner) start(version string) chan struct{} {
	l.mu.Lock()
	if l.running != nil && codexaccountmodels.CompareVersions(l.runningVersion, version) >= 0 {
		done := l.running
		l.mu.Unlock()
		return done
	}
	previous := l.running
	done := make(chan struct{})
	l.running = done
	l.runningVersion = version
	l.mu.Unlock()
	go func() {
		if previous != nil {
			// One lookup at a time: a newer version waits for the older one.
			<-previous
		}
		l.run(version)
		l.mu.Lock()
		if l.running == done {
			l.running = nil
			l.runningVersion = ""
		}
		l.mu.Unlock()
		close(done)
	}()
	return done
}

// wait waits for done, at most devyreCodexModelsWait and while ctx lives, and
// reports whether the lookup ended.
func (l *devyreCodexModelLearner) wait(ctx context.Context, done <-chan struct{}) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	timer := time.NewTimer(devyreCodexModelsWait)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func (l *devyreCodexModelLearner) run(version string) {
	credentials := l.credentials()
	keep := make(map[string]struct{}, len(credentials))
	for _, auth := range credentials {
		keep[auth.ID] = struct{}{}
	}
	l.store.Retain(keep)
	if len(credentials) == 0 {
		return
	}
	work := make(chan *coreauth.Auth)
	var wg sync.WaitGroup
	workers := min(devyreCodexModelsWorkers, len(credentials))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for auth := range work {
				l.learn(auth, version)
			}
		}()
	}
	for _, auth := range credentials {
		work <- auth
	}
	close(work)
	wg.Wait()
	l.mu.Lock()
	l.lastEnded = l.now()
	l.mu.Unlock()
}

func (l *devyreCodexModelLearner) learn(auth *coreauth.Auth, version string) {
	ctx, cancel := context.WithTimeout(context.Background(), devyreCodexModelsFetchTimeout)
	defer cancel()
	// A 401 renews the token once and asks again (devyre_lookup_refusal.go).
	body, errFetch := devyreLookUp(ctx, l.s.devyreManager(), auth, func(read *coreauth.Auth) ([]byte, error) {
		return l.fetch(ctx, read, version)
	})
	// Its reads held, or refused into a hold now: said once a hold, and nothing more until it ends
	// (round 11 of Anvil's convenience audit, F9: 96 warnings a day of one refused token).
	if until, held := l.heldReads(auth, errFetch); held {
		if l.noteHold(auth.ID, until) {
			log.WithField("auth_index", auth.Index).Infof("codex account models: OpenAI refuses the reads of a credential; its catalog lookups wait with them until %s, and its catalog stands", until.UTC().Format(time.RFC3339))
		}
		if _, had := l.store.Get(auth.ID); had {
			return
		}
		// Not asked again before the hold's end: answered, with no models of its own, so the
		// account's list is known (Pending) and its catalog stands.
		errFetch = nil
	}
	acrossBackstop := l.forbidden.note(auth.ID, devyreListForbidden(errFetch), l.now())
	var entries []map[string]any
	_, had := l.store.Get(auth.ID)
	if errFetch == nil && body != nil {
		entries, errFetch = codexaccountmodels.ParseCatalog(body)
	} else if errFetch != nil && !had && devyreDefinitiveRefusal(errFetch, auth, acrossBackstop) {
		// Asking again soon cannot change it: answered, with no models of its own, so the
		// account's list is known (Pending). One that answered before keeps that answer.
		log.WithError(errFetch).Warnf("codex account models: OpenAI refused the lookup for a credential (index=%s); its catalog stands", auth.Index)
		entries, errFetch = nil, nil
	}
	if errFetch != nil {
		l.mu.Lock()
		l.failedAt[auth.ID] = l.now()
		l.mu.Unlock()
		log.WithError(errFetch).Warnf("codex account models: could not ask OpenAI for auth=%s; keeping what it had", auth.ID)
		return
	}
	l.mu.Lock()
	delete(l.failedAt, auth.ID)
	l.mu.Unlock()
	learned := codexaccountmodels.Learned{ClientVersion: version, At: l.now(), Entries: entries}
	if !l.store.Set(auth.ID, learned) {
		return
	}
	log.Infof("codex account models: auth=%s client_version=%s models=%s", auth.ID, version, strings.Join(learned.Slugs(), ","))
	l.register(auth)
}

// heldReads reports whether auth's reads are held after its lookup (err: a lookup not made while
// they were, or one refused into a hold now), and until when.
func (l *devyreCodexModelLearner) heldReads(auth *coreauth.Auth, err error) (time.Time, bool) {
	var held *devyreReadsHeld
	if errors.As(err, &held) {
		return held.Until, true
	}
	if devyreListStatus(err) != http.StatusUnauthorized || l.s == nil || l.s.coreManager == nil {
		return time.Time{}, false
	}
	current, ok := l.s.coreManager.GetByID(auth.ID)
	if !ok {
		return time.Time{}, false
	}
	return coreauth.ReadsHeldUntil(current, l.now())
}

// noteHold reports whether a hold until until is one this credential's lookups have not said yet:
// a refused read never lengthens a hold under way, so each hold has an end of its own.
func (l *devyreCodexModelLearner) noteHold(authID string, until time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if said, ok := l.heldUntil[authID]; ok && said.Equal(until) {
		return false
	}
	l.heldUntil[authID] = until
	return true
}

func (l *devyreCodexModelLearner) executorFetch(ctx context.Context, auth *coreauth.Auth, clientVersion string) ([]byte, error) {
	if l.s == nil || l.s.coreManager == nil {
		return nil, errDevyreNoCodexExecutor
	}
	executor, ok := l.s.coreManager.Executor("codex")
	if !ok || executor == nil {
		return nil, errDevyreNoCodexExecutor
	}
	fetcher, ok := executor.(devyreCodexModelsFetcher)
	if !ok {
		return nil, errDevyreNoCodexExecutor
	}
	return fetcher.DevyreFetchAccountModels(ctx, auth, clientVersion)
}

// serviceCredentials lists the enabled Codex OAuth credentials: an API key has
// no ChatGPT account to ask.
func (l *devyreCodexModelLearner) serviceCredentials() []*coreauth.Auth {
	if l.s == nil || l.s.coreManager == nil {
		return nil
	}
	var out []*coreauth.Auth
	for _, auth := range l.s.coreManager.List() {
		if auth == nil || auth.ID == "" || auth.Disabled || auth.Status == coreauth.StatusDisabled {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(auth.Provider), "codex") {
			continue
		}
		if auth.AuthKind() == coreauth.AuthKindAPIKey {
			continue
		}
		out = append(out, auth)
	}
	return out
}

type devyreCodexModelsError string

func (e devyreCodexModelsError) Error() string { return string(e) }

const errDevyreNoCodexExecutor = devyreCodexModelsError("codex account models: no Codex executor can ask OpenAI")
