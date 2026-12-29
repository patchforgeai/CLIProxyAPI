package auth

// devyre: the router asks itself, at an account hold's end (devyre_account_hold.go), whether the
// provider refuses the account still. Until a request on the account works, the listing says it is
// refused (`terms_held`, `organization_held`), so Anvil sends it no turn: were the router to wait for
// one, an account held so with every other one would never be asked again, and every turn would be
// refused until a restart, the terms long accepted (the attack's second round, its major). So at
// the hold's end the router sends one request of its own with the account's token, the smallest that
// meets the refusal (one token of the model it came on: devyre_ask.go), and takes its answer as any
// request's: one that works lets go of the hold, the account's refusal holds it again, and any other
// answer (a limit, an outage) leaves it held and asks again at the next end, on the cheapest model
// the account serves, so a refusal of the first model alone never holds it for good. A hold whose
// try finds the account turned off or signed out is let go: once it serves again, its next request
// is the question, as after a restart (the attack's third round: an account turned off and on while
// held kept its hold with no try, and every turn was refused until a restart).

import (
	"time"

	log "github.com/sirupsen/logrus"
)

// devyreArmHoldTry sets the credential's try for at by the wall clock, replacing one set before.
// The caller holds m.mu.
func (m *Manager) devyreArmHoldTry(authID string, at time.Time) {
	if m == nil || authID == "" || at.IsZero() {
		return
	}
	if m.devyre.holdTries == nil {
		m.devyre.holdTries = make(map[string]*time.Timer)
	}
	if timer := m.devyre.holdTries[authID]; timer != nil {
		timer.Stop()
	}
	// The wall-clock remainder, as the try checks it: a wall clock stepped back while the hold
	// waits leaves the monotonic remainder spent, and a timer armed by it would fire and re-arm
	// at once, over and over, each time taking the manager's lock (the attack's fifth round).
	m.devyre.holdTries[authID] = time.AfterFunc(time.Until(at.Round(0)), func() { m.devyreTryHold(authID) })
}

// devyreStopHoldTries stops every try set (the manager's stop).
func (m *Manager) devyreStopHoldTries() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, timer := range m.devyre.holdTries {
		timer.Stop()
		delete(m.devyre.holdTries, id)
	}
}

// DevyreAskDueHolds asks each held credential whose try is due by the wall clock at now, and not on
// its way already: the management handler's minute tick calls it. A hold's timer runs on the
// monotonic clock, which stops while a Mac sleeps, so after a wake it fires late by the sleep's
// length; the tick asks within a minute of the wake instead (the attack's fourth round).
func (m *Manager) DevyreAskDueHolds(now time.Time) {
	if m == nil {
		return
	}
	wall := now.Round(0)
	var due []string
	m.mu.Lock()
	for id, auth := range m.auths {
		if auth == nil || !auth.devyreHold.held() || m.devyre.asking[id] {
			continue
		}
		if next := auth.devyreHold.nextTry; !next.IsZero() && !next.Round(0).After(wall) {
			due = append(due, id)
		}
	}
	m.mu.Unlock()
	for _, id := range due {
		go m.devyreTryHoldAt(id, now)
	}
}

// devyreTryHold is devyreTryHoldAt now: a hold's timer.
func (m *Manager) devyreTryHold(authID string) {
	m.devyreTryHoldAt(authID, time.Now())
}

// devyreTryHoldAt asks whether a held credential's account is refused still, once its hold has ended
// by the wall clock at now: one request with its token, its answer marked as any request's
// (MarkResult). A credential no longer held, removed, turned off or signed out is asked nothing,
// and one whose ask is on its way already is not asked again.
func (m *Manager) devyreTryHoldAt(authID string, now time.Time) {
	m.mu.Lock()
	if m.devyre.asking[authID] {
		m.mu.Unlock()
		return
	}
	auth := m.auths[authID]
	if auth == nil || !auth.devyreHold.held() {
		delete(m.devyre.holdTries, authID)
		m.mu.Unlock()
		return
	}
	if auth.Disabled || auth.Status == StatusDisabled || hasEndedSignIn(auth) {
		// Off or signed out: nothing to ask now, and a hold kept with no try would outlive it.
		delete(m.devyre.holdTries, authID)
		devyreDropHold(auth, now)
		log.WithFields(signInLogFields(auth)).Infof("%s: its hold let go: it is turned off or signed out; its next request asks", signInName(auth))
		m.mu.Unlock()
		return
	}
	if next := auth.devyreHold.nextTry; next.Round(0).After(now.Round(0)) {
		// A refusal since held it again: its own try is set for then.
		m.devyreArmHoldTry(authID, next)
		m.mu.Unlock()
		return
	}
	if timer := m.devyre.holdTries[authID]; timer != nil {
		timer.Stop()
	}
	delete(m.devyre.holdTries, authID)
	if m.devyre.asking == nil {
		m.devyre.asking = make(map[string]bool)
	}
	m.devyre.asking[authID] = true
	defer func() {
		m.mu.Lock()
		delete(m.devyre.asking, authID)
		m.mu.Unlock()
	}()
	snapshot := auth.Clone()
	model := auth.devyreHold.model
	m.mu.Unlock()
	if model == "" {
		model = devyreAskModel
	}
	result := m.devyreAsk(snapshot, model)

	m.mu.Lock()
	defer m.mu.Unlock()
	auth = m.auths[authID]
	held := auth != nil && auth.devyreHold.held()
	fields := signInLogFields(snapshot)
	if !held {
		log.WithFields(fields).Infof("%s: asked whether its account is refused still: it serves again", signInName(snapshot))
		return
	}
	fields["refusal"] = string(auth.devyreHold.refusal)
	if auth.devyreHold.nextTry.After(time.Now()) {
		// The refusal again: held for another holdFor, its try set by MarkResult.
		log.WithFields(fields).Infof("%s: asked whether its account is refused still: it is (%s)", signInName(snapshot), auth.devyreHold.refusal)
		return
	}
	// Another answer says nothing of the account: held, and asked again at the next end, on the
	// cheapest model the account serves (a refusal of the first model alone is no answer about the
	// account).
	next := time.Now().Add(auth.devyreHold.refusal.holdFor())
	auth.devyreHold.nextTry = next
	auth.devyreHold.model = devyreAskModels(authID)[0]
	m.devyreArmHoldTry(authID, next)
	status := 0
	if result.Error != nil {
		status = result.Error.StatusCode()
	}
	log.WithFields(fields).WithField("status", status).
		Infof("%s: asked whether its account is refused still: no answer about it; asked again at %s", signInName(snapshot), next.UTC().Format(time.RFC3339))
}

// devyreDropHold lets go of an account's hold with no answer about it (the account turned off or
// signed out): its state as the hold left it is taken back, its own (turned off) kept.
func devyreDropHold(auth *Auth, now time.Time) {
	disabled := auth.Disabled || auth.Status == StatusDisabled
	devyreReleaseHold(auth, now)
	if disabled {
		auth.Status = StatusDisabled
	}
}
