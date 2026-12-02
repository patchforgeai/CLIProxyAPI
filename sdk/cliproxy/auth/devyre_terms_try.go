package auth

// devyre: the router asks itself, at a terms hold's end, whether an inference-only token's account
// had its terms accepted (devyre_long_lived.go, termsHold). Until a request on the account works, the
// listing says it waits for its terms (`terms_held`), so Anvil sends it no turn: were the router to
// wait for one, an account held so with every other one would never be asked again, and every turn
// would be refused until a restart, the terms long accepted (the attack's second round, its major).
// Nothing else can ask: such a token reads no account settings. So at the hold's end the router
// sends one request of its own with the account's token, the smallest that meets the terms (one
// token of the model the refusal came on, as Claude Code would send it), and takes its answer as
// any request's: one that works lets go of the hold, the terms refusal holds it again, and any
// other answer (a limit, an outage) leaves it held and asks again at the next end, on the cheapest
// model the account serves, so a refusal of the first model alone never holds it for good. A hold
// whose try finds the account turned off or signed out is let go: once it serves again, its next
// request is the question, as after a restart (the attack's third round: an account turned off and
// on while held kept its hold with no try, and every turn was refused until a restart).

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
	log "github.com/sirupsen/logrus"
)

const (
	// termsTryTimeout bounds the request that asks.
	termsTryTimeout = 30 * time.Second
	// termsTryModel is the model asked with where the refusal named none.
	termsTryModel = "claude-haiku-4-5"
)

// devyreArmTermsTry sets the credential's try for at by the wall clock, replacing one set before.
// The caller holds m.mu.
func (m *Manager) devyreArmTermsTry(authID string, at time.Time) {
	if m == nil || authID == "" || at.IsZero() {
		return
	}
	if m.devyre.termsTries == nil {
		m.devyre.termsTries = make(map[string]*time.Timer)
	}
	if timer := m.devyre.termsTries[authID]; timer != nil {
		timer.Stop()
	}
	// The wall-clock remainder, as the try checks it: a wall clock stepped back while the hold
	// waits leaves the monotonic remainder spent, and a timer armed by it would fire and re-arm
	// at once, over and over, each time taking the manager's lock (the attack's fifth round).
	m.devyre.termsTries[authID] = time.AfterFunc(time.Until(at.Round(0)), func() { m.devyreTryTerms(authID) })
}

// devyreStopTermsTries stops every try set (the manager's stop).
func (m *Manager) devyreStopTermsTries() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, timer := range m.devyre.termsTries {
		timer.Stop()
		delete(m.devyre.termsTries, id)
	}
}

// DevyreAskDueTerms asks each held credential whose try is due by the wall clock at now, and not on
// its way already: the management handler's minute tick calls it. A hold's timer runs on the
// monotonic clock, which stops while a Mac sleeps, so after a wake it fires late by the sleep's
// length; the tick asks within a minute of the wake instead (the attack's fourth round).
func (m *Manager) DevyreAskDueTerms(now time.Time) {
	if m == nil {
		return
	}
	wall := now.Round(0)
	var due []string
	m.mu.Lock()
	for id, auth := range m.auths {
		if auth == nil || auth.devyreLongLived.termsSince.IsZero() || m.devyre.termsAsking[id] {
			continue
		}
		if next := auth.devyreLongLived.termsNextTry; !next.IsZero() && !next.Round(0).After(wall) {
			due = append(due, id)
		}
	}
	m.mu.Unlock()
	for _, id := range due {
		go m.devyreTryTermsAt(id, now)
	}
}

// devyreTryTerms is devyreTryTermsAt now: a hold's timer.
func (m *Manager) devyreTryTerms(authID string) {
	m.devyreTryTermsAt(authID, time.Now())
}

// devyreTryTermsAt asks whether a held credential's terms were accepted, once its hold has ended by
// the wall clock at now: one request with its token, its answer marked as any request's
// (MarkResult). A credential no longer held, removed, turned off or signed out is asked nothing,
// and one whose ask is on its way already is not asked again.
func (m *Manager) devyreTryTermsAt(authID string, now time.Time) {
	m.mu.Lock()
	if m.devyre.termsAsking[authID] {
		m.mu.Unlock()
		return
	}
	auth := m.auths[authID]
	if auth == nil || auth.devyreLongLived.termsSince.IsZero() {
		delete(m.devyre.termsTries, authID)
		m.mu.Unlock()
		return
	}
	if auth.Disabled || auth.Status == StatusDisabled || hasEndedSignIn(auth) {
		// Off or signed out: nothing to ask now, and a hold kept with no try would outlive it.
		delete(m.devyre.termsTries, authID)
		devyreDropTermsHold(auth, now)
		log.WithFields(signInLogFields(auth)).Infof("%s: its terms hold let go: it is turned off or signed out; its next request asks", signInName(auth))
		m.mu.Unlock()
		return
	}
	if next := auth.devyreLongLived.termsNextTry; next.Round(0).After(now.Round(0)) {
		// A refusal since held it again: its own try is set for then.
		m.devyreArmTermsTry(authID, next)
		m.mu.Unlock()
		return
	}
	if timer := m.devyre.termsTries[authID]; timer != nil {
		timer.Stop()
	}
	delete(m.devyre.termsTries, authID)
	if m.devyre.termsAsking == nil {
		m.devyre.termsAsking = make(map[string]bool)
	}
	m.devyre.termsAsking[authID] = true
	defer func() {
		m.mu.Lock()
		delete(m.devyre.termsAsking, authID)
		m.mu.Unlock()
	}()
	snapshot := auth.Clone()
	model := auth.devyreLongLived.termsModel
	ask := m.devyre.termsAsk
	m.mu.Unlock()
	if model == "" {
		model = termsTryModel
	}
	if ask == nil {
		ask = m.devyreAskTerms
	}

	ctx, cancel := context.WithTimeout(context.Background(), termsTryTimeout)
	defer cancel()
	err := ask(ctx, snapshot, model)
	result := Result{
		AuthID:   authID,
		Provider: snapshot.Provider,
		Model:    model,
		Success:  err == nil,
		SentWith: TokenDigest(authAccessToken(snapshot)),
	}
	if err != nil {
		result.Error = resultErrorFromError(err)
	}
	m.MarkResult(ctx, result)

	m.mu.Lock()
	defer m.mu.Unlock()
	auth = m.auths[authID]
	held := auth != nil && !auth.devyreLongLived.termsSince.IsZero()
	fields := signInLogFields(snapshot)
	if !held {
		log.WithFields(fields).Infof("%s: asked whether its account's terms were accepted: it serves again", signInName(snapshot))
		return
	}
	if auth.devyreLongLived.termsNextTry.After(time.Now()) {
		// The terms refusal again: held for another termsHold, its try set by MarkResult.
		log.WithFields(fields).Infof("%s: asked whether its account's terms were accepted: not yet", signInName(snapshot))
		return
	}
	// Another answer says nothing of the terms: held, and asked again at the next end, on the
	// cheapest model the account serves (a refusal of the first model alone is no answer about the
	// account).
	next := time.Now().Add(termsHold)
	auth.devyreLongLived.termsNextTry = next
	auth.devyreLongLived.termsModel = cheapestModelOf(authID)
	m.devyreArmTermsTry(authID, next)
	status := 0
	if result.Error != nil {
		status = result.Error.StatusCode()
	}
	log.WithFields(fields).WithField("status", status).
		Infof("%s: asked whether its account's terms were accepted: no answer about them; asked again at %s", signInName(snapshot), next.UTC().Format(time.RFC3339))
}

// devyreDropTermsHold lets go of a terms hold with no answer about the terms (the account turned off
// or signed out): its state as the hold left it is taken back, its own (turned off) kept.
func devyreDropTermsHold(auth *Auth, now time.Time) {
	disabled := auth.Disabled || auth.Status == StatusDisabled
	devyreReleaseTermsHold(auth, now)
	if disabled {
		auth.Status = StatusDisabled
	}
}

// cheapestModelOf is the cheapest model the credential serves to ask about its terms with: a Haiku
// one it lists, else termsTryModel.
func cheapestModelOf(authID string) string {
	models := registry.GetGlobalRegistry().GetModelsForClient(authID)
	ids := make([]string, 0, len(models))
	for _, model := range models {
		if model != nil && strings.Contains(strings.ToLower(model.ID), "haiku") {
			ids = append(ids, model.ID)
		}
	}
	if len(ids) == 0 {
		return termsTryModel
	}
	sort.Strings(ids)
	return ids[len(ids)-1]
}

// devyreAskTerms sends the request that asks through the credential's executor, as Claude Code
// would send it: one token of model, in Claude's own format.
func (m *Manager) devyreAskTerms(ctx context.Context, auth *Auth, model string) error {
	executor := m.executorFor(strings.ToLower(strings.TrimSpace(auth.Provider)))
	if executor == nil {
		return &Error{Code: "executor_not_found", Message: "no executor for the credential's provider"}
	}
	payload, errPayload := json.Marshal(map[string]any{
		"model":      model,
		"max_tokens": 1,
		"messages":   []map[string]any{{"role": "user", "content": "Hi"}},
	})
	if errPayload != nil {
		return errPayload
	}
	_, err := executor.Execute(ctx, auth, cliproxyexecutor.Request{Model: model, Payload: payload}, cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FormatClaude,
		Metadata:     map[string]any{},
	})
	return err
}
