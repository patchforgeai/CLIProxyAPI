package cliproxy

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// devyre: the models Anthropic offers each Claude account, asked of Anthropic
// with the account's own credential (internal/claudeaccountmodels has the why).
// A lookup asks every Claude credential that reaches Anthropic at once, one
// lookup at a time:
//
//   - when a Claude client asks for its model list (GET /v1/models); the list
//     waits for credentials that have no answer yet, and stale answers are
//     refreshed behind it;
//   - when such a list is asked fresh (handlers.ListAskedFresh: Anvil's model
//     menu opening), unless a lookup ended within devyreClaudeModelsFreshGap;
//     the list waits for it;
//   - when a request names a model no credential serves: it waits for a running
//     lookup, or starts one unless one ended within devyreClaudeModelsRetryGap;
//   - once at start.
//
// A credential whose lookup fails keeps what it had. What changed is registered
// again at once, so routing and the model lists follow without a restart.
const (
	// devyreClaudeModelsFetchTimeout bounds one credential's lookup.
	devyreClaudeModelsFetchTimeout = 15 * time.Second
	// devyreClaudeModelsWait is the longest a model list or a request waits.
	devyreClaudeModelsWait = 10 * time.Second
	// devyreClaudeModelsTTL is how long an answer stands before it is refreshed.
	devyreClaudeModelsTTL = 15 * time.Minute
	// devyreClaudeModelsRetryGap spaces the lookups an unknown model starts,
	// and a failed credential's next attempt.
	devyreClaudeModelsRetryGap = time.Minute
	// devyreClaudeModelsFreshGap spaces the lookups a list asked fresh starts
	// (Refresh): Anvil asks so as its model menu opens, at most once a minute
	// a window.
	devyreClaudeModelsFreshGap = time.Minute
	// devyreClaudeModelsPendingGap spaces them instead while a credential has no
	// answer in this launch (Pending): it may serve a model the router would
	// otherwise refuse as unknown, so it is asked again soon. On 2026-11-27 the
	// router started with no network yet, every lookup failed, and for the
	// minute until it asked again it refused Claude Fable 5.2 as unknown.
	devyreClaudeModelsPendingGap = 10 * time.Second
	// devyreClaudeModelsWorkers bounds the credentials asked at once.
	devyreClaudeModelsWorkers = 4
	// devyreClaudeModelsMaxPages bounds the pages read for one credential.
	devyreClaudeModelsMaxPages = 10
)

// devyreClaudeModelsFetcher is the Claude executor's lookup
// (executor.ClaudeExecutor.DevyreFetchAccountModels).
type devyreClaudeModelsFetcher interface {
	DevyreFetchAccountModels(ctx context.Context, auth *coreauth.Auth, afterID string) ([]byte, error)
}

type devyreClaudeModelLearner struct {
	s     *Service
	store *claudeaccountmodels.Store
	now   func() time.Time
	// fetch asks Anthropic for one page of one credential's list (the
	// executor's; tests replace it).
	fetch func(ctx context.Context, auth *coreauth.Auth, afterID string) ([]byte, error)
	// credentials lists the Claude credentials to ask (tests replace it).
	credentials func() []*coreauth.Auth
	// register registers a credential's models again (tests replace it).
	register func(auth *coreauth.Auth)

	mu sync.Mutex
	// running is closed when the running lookup ends; nil when none runs.
	running chan struct{}
	// lastEnded is when the last lookup that asked a credential ended.
	lastEnded time.Time
	// failedAt is when each credential's last lookup failed.
	failedAt map[string]time.Time
	// lookups follows what each credential's lookups met in this launch (devyreJudgeLookup).
	lookups *devyreRefusedLookups
	// refusedLists holds the credentials whose last lookup was refused for good, with its status
	// (401 for one whose reads are held): their registration stands on the catalog alone, and a
	// model no list names goes to them on trial (devyre_claude_model_trials.go).
	refusedLists map[string]int
	// said holds the credentials whose refusal for good was warned of in this launch: a lookup
	// refused so again is said at debug (round 5 of Anvil's convenience audit: one account's 403
	// warned at every lookup, about 380 times a day).
	said map[string]bool
	// looked holds the inference-only credentials whose first lookup in this launch was logged.
	looked map[string]bool
	// trials are the models sent on trial (devyreTrials; tests replace it).
	trials *devyreModelTrials
	// served reports whether a registration serves model (tests replace it).
	served func(model string) bool
}

func newDevyreClaudeModelLearner(s *Service) *devyreClaudeModelLearner {
	l := &devyreClaudeModelLearner{
		s:            s,
		store:        claudeaccountmodels.Default(),
		now:          time.Now,
		failedAt:     make(map[string]time.Time),
		lookups:      newDevyreRefusedLookups(),
		refusedLists: make(map[string]int),
		said:         make(map[string]bool),
		looked:       make(map[string]bool),
		trials:       devyreTrials,
		served:       func(model string) bool { return len(util.GetProviderName(model)) > 0 },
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

// devyreStartClaudeAccountModels installs the learner for the request paths and
// asks Anthropic once for the credentials loaded at start.
func (s *Service) devyreStartClaudeAccountModels() {
	if s == nil || s.coreManager == nil {
		return
	}
	learner := newDevyreClaudeModelLearner(s)
	claudeaccountmodels.SetLearner(learner)
	// Anthropic's answers to the models sent on trial (devyre_claude_model_trials.go).
	s.coreManager.SetResultPolicy(devyreChainResultPolicy(s.coreManager.ResultPolicy(), learner.devyreTrialResult))
	go learner.Ensure(context.Background())
}

// devyreWithAccountClaudeModels adds to a Claude credential's catalog models
// every model Anthropic lists for its account that the catalog lacks, described
// by Anthropic's entry. The catalog's models stay: its ids include dated and
// older names Claude clients still send, which Anthropic's list may name
// differently, so the list only adds. Before Anthropic has answered, the
// catalog stands alone.
func devyreWithAccountClaudeModels(authID string, models []*ModelInfo) []*ModelInfo {
	learned, _ := claudeaccountmodels.Default().Get(authID)
	// And the models no list names that are sent to it on trial (devyre_claude_model_trials.go).
	return devyreAddModels(models, append(claudeaccountmodels.ModelInfos(learned), devyreTrials.infos(authID)...))
}

// devyreAddModels adds to models each of adding they lack (by lower-cased id): an account's own
// models, and the ones sent to it on trial.
func devyreAddModels(models, adding []*ModelInfo) []*ModelInfo {
	if len(adding) == 0 {
		return models
	}
	have := make(map[string]struct{}, len(models)+len(adding))
	for _, model := range models {
		if model != nil {
			have[strings.ToLower(model.ID)] = struct{}{}
		}
	}
	for _, info := range adding {
		key := strings.ToLower(info.ID)
		if _, dup := have[key]; dup {
			continue
		}
		have[key] = struct{}{}
		models = append(models, info)
	}
	return models
}

func (l *devyreClaudeModelLearner) Ensure(ctx context.Context) {
	credentials := l.credentials()
	if len(credentials) == 0 {
		return
	}
	now := l.now()
	missing, stale := false, false
	for _, auth := range credentials {
		learned, ok := l.store.Get(auth.ID)
		switch {
		case !ok:
			// No answer in this launch: asked again soon (Pending).
			if !l.recentlyFailed(auth.ID, now, devyreClaudeModelsPendingGap) {
				missing = true
			}
		case now.Sub(learned.At) >= devyreClaudeModelsTTL:
			stale = true
		}
	}
	if !missing && !stale {
		return
	}
	done := l.start()
	if missing {
		l.wait(ctx, done)
	}
}

// Refresh answers a list asked fresh (claudeaccountmodels.Refresher): Anthropic
// is asked again and the list waits for its answer (devyreClaudeModelsWait at
// most), unless a lookup ended within devyreClaudeModelsFreshGap, whose answers
// stand. One running is joined. Then it is any list (Ensure). A model Anthropic
// made available since the last answers is listed now, not once they are
// devyreClaudeModelsTTL old and a later list has refreshed them behind it.
func (l *devyreClaudeModelLearner) Refresh(ctx context.Context) {
	if len(l.credentials()) == 0 {
		return
	}
	l.mu.Lock()
	running := l.running != nil
	recent := !l.lastEnded.IsZero() && l.now().Sub(l.lastEnded) < devyreClaudeModelsFreshGap
	l.mu.Unlock()
	if running || !recent {
		l.wait(ctx, l.start())
	}
	l.Ensure(ctx)
}

func (l *devyreClaudeModelLearner) Resolve(ctx context.Context, model string) bool {
	credentials := l.credentials()
	if strings.TrimSpace(model) == "" || len(credentials) == 0 {
		return false
	}
	// While a credential has no answer in this launch, the lookup is due sooner.
	gap := devyreClaudeModelsRetryGap
	if l.unanswered(credentials) {
		gap = devyreClaudeModelsPendingGap
	}
	l.mu.Lock()
	done := l.running
	recent := !l.lastEnded.IsZero() && l.now().Sub(l.lastEnded) < gap
	l.mu.Unlock()
	ended := false
	if done != nil || !recent {
		if done == nil {
			done = l.start()
		}
		ended = l.wait(ctx, done)
	}
	// A Claude model no list names goes on trial to the accounts whose list Anthropic forbids
	// (devyre_claude_model_trials.go).
	if l.devyreTryUnlisted(model) {
		return true
	}
	return ended
}

func (l *devyreClaudeModelLearner) recentlyFailed(authID string, now time.Time, gap time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	at, ok := l.failedAt[authID]
	return ok && now.Sub(at) < gap
}

// unanswered reports whether one of credentials has no answer in this launch.
func (l *devyreClaudeModelLearner) unanswered(credentials []*coreauth.Auth) bool {
	for _, auth := range credentials {
		if _, ok := l.store.Get(auth.ID); !ok {
			return true
		}
	}
	return false
}

// Pending reports whether an enabled credential has no answer from Anthropic in
// this launch (claudeaccountmodels.Pending), and how soon a lookup is asked
// again: while one runs, at once; else once the pending gap since the last one
// has passed, a second at least.
func (l *devyreClaudeModelLearner) Pending() (bool, time.Duration) {
	if !l.unanswered(l.credentials()) {
		return false, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.running != nil || l.lastEnded.IsZero() {
		return true, time.Second
	}
	return true, max(devyreClaudeModelsPendingGap-l.now().Sub(l.lastEnded), time.Second)
}

// start begins a lookup unless one already runs, and returns the channel closed
// when the lookup ends.
func (l *devyreClaudeModelLearner) start() chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.running != nil {
		return l.running
	}
	done := make(chan struct{})
	l.running = done
	go func() {
		l.run()
		l.mu.Lock()
		l.running = nil
		l.lastEnded = l.now()
		l.mu.Unlock()
		close(done)
	}()
	return done
}

// wait waits for done, at most devyreClaudeModelsWait and while ctx lives, and
// reports whether the lookup ended.
func (l *devyreClaudeModelLearner) wait(ctx context.Context, done <-chan struct{}) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	timer := time.NewTimer(devyreClaudeModelsWait)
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

func (l *devyreClaudeModelLearner) run() {
	credentials := l.credentials()
	keep := make(map[string]struct{}, len(credentials))
	for _, auth := range credentials {
		keep[auth.ID] = struct{}{}
	}
	l.store.Retain(keep)
	l.trials.retain(keep)
	if len(credentials) == 0 {
		return
	}
	work := make(chan *coreauth.Auth)
	var wg sync.WaitGroup
	workers := min(devyreClaudeModelsWorkers, len(credentials))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for auth := range work {
				l.learn(auth)
			}
		}()
	}
	for _, auth := range credentials {
		work <- auth
	}
	close(work)
	wg.Wait()
}

func (l *devyreClaudeModelLearner) learn(auth *coreauth.Auth) {
	ctx, cancel := context.WithTimeout(context.Background(), devyreClaudeModelsFetchTimeout)
	defer cancel()
	// A 401 renews the token once and asks again (devyre_lookup_refusal.go).
	entries, errFetch := devyreLookUp(ctx, l.s.devyreManager(), auth, func(read *coreauth.Auth) ([]claudeaccountmodels.Entry, error) {
		return l.fetchAll(ctx, read)
	})
	l.logFirstLongLivedLookup(auth, entries, errFetch)
	judged := devyreJudgeLookup(l.s.devyreManager(), l.lookups, auth, errFetch, l.now())
	// Its reads held, or refused into a hold now: said once a hold, and nothing more until it ends,
	// as Codex's learner says it (round 12 of Anvil's convenience audit, A/B's F2: Claude's kept
	// such a credential pending, its lists not known, for the whole launch).
	if judged.newHold {
		log.WithField("auth_index", auth.Index).Infof("claude account models: Anthropic refuses the reads of a credential; its lookups wait with them until %s, its catalog stands, and a model no list names is sent to it on trial", judged.heldUntil.UTC().Format(time.RFC3339))
	}
	if judged.answered {
		status := devyreListStatus(errFetch)
		if judged.held {
			status = http.StatusUnauthorized
		}
		l.mu.Lock()
		l.refusedLists[auth.ID] = status
		first := !l.said[auth.ID] && !judged.held
		if !judged.held {
			l.said[auth.ID] = true
		}
		l.mu.Unlock()
		// Said once a launch: asked again, it answers the same (about 380 times a day for one
		// account before); a hold of its reads is said by the hold itself.
		if !judged.held {
			entry := log.WithError(errFetch).WithField("auth_index", auth.Index)
			if first {
				entry.Warn("claude account models: Anthropic refused the lookup for a credential; its catalog stands, and a model no list names is sent to it on trial")
			} else {
				entry.Debug("claude account models: Anthropic refused the lookup for a credential again")
			}
		}
	}
	if _, had := l.store.Get(auth.ID); !had && judged.answered {
		// Asking again soon cannot change it (devyreDefinitiveRefusal, the rule Codex's learner
		// follows too): answered, with no models of its own, so the account's list is known
		// (Pending). One that answered before keeps that answer.
		entries, errFetch = nil, nil
	}
	if errFetch != nil {
		l.mu.Lock()
		l.failedAt[auth.ID] = l.now()
		l.mu.Unlock()
		// One its reads' hold kept from asking waits with them, said by the hold itself.
		if judged.held {
			log.WithField("auth_index", auth.Index).Debugf("claude account models: its reads are held until %s; keeping what it had", judged.heldUntil.UTC().Format(time.RFC3339))
		} else if !judged.answered {
			log.WithError(errFetch).WithField("auth_index", auth.Index).Warn("claude account models: could not ask Anthropic for a credential; keeping what it had")
		}
		return
	}
	l.mu.Lock()
	delete(l.failedAt, auth.ID)
	if len(entries) > 0 {
		delete(l.refusedLists, auth.ID)
		delete(l.said, auth.ID)
	}
	l.mu.Unlock()
	learned := claudeaccountmodels.Learned{At: l.now(), Entries: entries}
	if !l.store.Set(auth.ID, learned) {
		return
	}
	log.WithField("auth_index", auth.Index).Infof("claude account models: models=%s", strings.Join(learned.IDs(), ","))
	l.register(auth)
}

// logFirstLongLivedLookup says, once a launch for each inference-only credential (a long-lived
// token's scope), what its first models lookup answered: its status and how many models it named,
// never a token. Whether such a token may read its account's list is what the first real one
// tells (round 5 of Anvil's convenience audit, finding 3).
func (l *devyreClaudeModelLearner) logFirstLongLivedLookup(auth *coreauth.Auth, entries []claudeaccountmodels.Entry, errFetch error) {
	if !coreauth.InferenceOnly(auth) {
		return
	}
	l.mu.Lock()
	first := !l.looked[auth.ID]
	l.looked[auth.ID] = true
	l.mu.Unlock()
	if !first {
		return
	}
	status := http.StatusOK
	if errFetch != nil {
		status = devyreListStatus(errFetch)
	}
	fields := log.Fields{"auth_index": auth.Index, "status": status, "models": len(entries)}
	if errFetch != nil && status == 0 {
		fields["error"] = errFetch.Error()
	}
	log.WithFields(fields).Info("claude account models: a long-lived token's first lookup here")
}

// devyreListStatus is the status a refused lookup was answered with (executor.DevyreModelListRefused),
// 0 for one that got no answer.
func devyreListStatus(err error) int {
	var refused interface{ ListStatus() int }
	if errors.As(err, &refused) {
		return refused.ListStatus()
	}
	return 0
}

// fetchAll reads every page of one credential's list.
func (l *devyreClaudeModelLearner) fetchAll(ctx context.Context, auth *coreauth.Auth) ([]claudeaccountmodels.Entry, error) {
	var pages []claudeaccountmodels.Page
	afterID := ""
	for range devyreClaudeModelsMaxPages {
		body, errFetch := l.fetch(ctx, auth, afterID)
		if errFetch != nil {
			return nil, errFetch
		}
		page, errParse := claudeaccountmodels.ParsePage(body)
		if errParse != nil {
			return nil, errParse
		}
		pages = append(pages, page)
		if !page.HasMore || page.LastID == "" || page.LastID == afterID {
			break
		}
		afterID = page.LastID
	}
	return claudeaccountmodels.Merge(pages...), nil
}

func (l *devyreClaudeModelLearner) executorFetch(ctx context.Context, auth *coreauth.Auth, afterID string) ([]byte, error) {
	if l.s == nil || l.s.coreManager == nil {
		return nil, errDevyreNoClaudeExecutor
	}
	executor, ok := l.s.coreManager.Executor("claude")
	if !ok || executor == nil {
		return nil, errDevyreNoClaudeExecutor
	}
	fetcher, ok := executor.(devyreClaudeModelsFetcher)
	if !ok {
		return nil, errDevyreNoClaudeExecutor
	}
	return fetcher.DevyreFetchAccountModels(ctx, auth, afterID)
}

// serviceCredentials lists the enabled Claude credentials that reach Anthropic
// itself: subscriptions (OAuth), and API keys with Anthropic's base URL. A key
// for another gateway has its own model list, which this lookup cannot know.
func (l *devyreClaudeModelLearner) serviceCredentials() []*coreauth.Auth {
	if l.s == nil || l.s.coreManager == nil {
		return nil
	}
	var out []*coreauth.Auth
	for _, auth := range l.s.coreManager.List() {
		if devyreAsksAnthropicForModels(auth) {
			out = append(out, auth)
		}
	}
	return out
}

func devyreAsksAnthropicForModels(auth *coreauth.Auth) bool {
	if auth == nil || auth.ID == "" || auth.Disabled || auth.Status == coreauth.StatusDisabled {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") {
		return false
	}
	base := ""
	if auth.Attributes != nil {
		base = strings.TrimSpace(auth.Attributes["base_url"])
	}
	if base == "" {
		return true
	}
	parsed, errParse := url.Parse(base)
	return errParse == nil && helps.IsAnthropicUpstreamURL(parsed)
}

type devyreClaudeModelsError string

func (e devyreClaudeModelsError) Error() string { return string(e) }

const errDevyreNoClaudeExecutor = devyreClaudeModelsError("claude account models: no Claude executor can ask Anthropic")
