package auth

// devyre: a request that no credential can take, while each one that takes it again in time is
// held for a limit, is refused as that limit: the model cooldown (429 model_cooldown, with when
// the first hold ends), whatever keeps the other credentials out until someone acts (signed out,
// an access token expired with no refresh to come, turned off).
//
// Upstream refuses with the model cooldown only when every candidate cools down, and otherwise
// with 503 "no auth available". So one signed-out account beside accounts at their limit made a
// usage limit read as a server outage: Claude Code retried the 503 ten times and ended the turn
// with "Claude's API returned a server error", and a client that waits for usage only after a
// limit (Anvil's sessions) left the session failed when the limit lifted. Seen on 2026-11-24: four
// of seven Claude accounts signed out on one computer, the other three at Fable's weekly limit.
//
// A credential whose sign-in its provider refused (an invalid grant, a refresh refused for good:
// the sign-in ended) is out until it is signed in again: signing in again changes its tokens,
// which clears it (Manager.Update). One whose access token the API refused (a 401) while its
// refreshes are fine is reconnecting instead (devyreAPIRefusalHold, as the listing says it:
// devyre_sign_in.go), back at the router's next try of it: a provider's incident refuses every
// token for a while and passes, and before 2026-12-01 (the attack on round 4 of Anvil's
// convenience audit) such a turn ended as a refused sign-in, the next ones within the 30 minutes
// as a server error. One the API keeps refusing (refusing, at each next try) stays reconnecting:
// nothing of its sign-in ended (a round that put it out after two tries made an incident past the
// hold a sign-out of every account). A credential that comes back by itself (another failure's
// retry time) is no limit and not out: beside one, the refusal stays the 503 it was.
//
// A request every candidate of which is reconnecting (its access token ran out, and the router
// renews it by itself: a passing refresh failure's next try, or the refresh that is due), each
// other one held for a limit or out until someone acts, is refused as that: 503
// accounts_reconnecting, with Retry-After at the first try or the first hold's end, whichever
// comes first (accountsReconnectingError). Upstream refused it as 503 "no auth available", which
// Claude Code read as a server error: the turn ended "Claude's API returned a server error" and
// nothing took the session up once an account was back (Anvil reads this refusal as passing and
// takes the session up as an account serves again).

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"
)

// devyreLimitSummary is what a refusal is decided by, over the candidates a request had.
type devyreLimitSummary struct {
	total        int
	cooling      int
	outForGood   int
	reconnecting int
	// Of the reconnecting ones, those the provider's API refuses (devyreAPIRefusalHold), not out
	// of an access token: what the refusal names as its cause.
	refused int
	// When the first hold of a cooling candidate ends.
	firstHoldEnds time.Time
	// When the router next tries to renew a reconnecting candidate's access token.
	firstTry time.Time
}

// add counts one candidate, blocked for `model` as isAuthBlockedForModel says, at now.
func (s *devyreLimitSummary) add(auth *Auth, model string, blocked bool, reason blockReason, next, now time.Time) {
	s.total++
	switch {
	case !blocked:
	case reason == blockReasonCooldown:
		s.cooling++
		s.firstHoldEnds = earlierTime(s.firstHoldEnds, next)
	default:
		if try, ok := devyreAPIRefusalHold(auth, model, now); ok {
			s.reconnecting++
			s.refused++
			s.firstTry = earlierTime(s.firstTry, try)
		} else if try, ok := devyreReconnecting(auth, now); ok {
			s.reconnecting++
			s.firstTry = earlierTime(s.firstTry, try)
		} else if next.IsZero() || devyreSignedOut(auth, model) {
			s.outForGood++
		}
	}
}

// merge adds another shard's summary (the mixed-provider scheduler's).
func (s *devyreLimitSummary) merge(other devyreLimitSummary) {
	s.total += other.total
	s.cooling += other.cooling
	s.outForGood += other.outForGood
	s.reconnecting += other.reconnecting
	s.refused += other.refused
	s.firstHoldEnds = earlierTime(s.firstHoldEnds, other.firstHoldEnds)
	s.firstTry = earlierTime(s.firstTry, other.firstTry)
}

// earlierTime is the earlier of two times, a zero one being none.
func earlierTime(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

// refusedAsLimit reports whether the request is refused as the limit that holds its candidates
// back: at least one cools down until a known time, and every other one is out for good.
func (s devyreLimitSummary) refusedAsLimit() bool {
	return s.cooling > 0 && s.cooling+s.outForGood == s.total && !s.firstHoldEnds.IsZero()
}

// refusedAsReconnecting reports whether the request is refused as reconnecting: at least one
// candidate waits only for the router to renew its access token, and every other one is held for
// a limit or out for good.
func (s devyreLimitSummary) refusedAsReconnecting() bool {
	return s.reconnecting > 0 && s.reconnecting+s.cooling+s.outForGood == s.total
}

// backIn is how long a request refused as reconnecting waits before it is worth sending again:
// until the first try to renew a token, or the first hold's end, whichever comes first.
func (s devyreLimitSummary) backIn(now time.Time) time.Duration {
	return max(earlierTime(s.firstTry, s.firstHoldEnds).Sub(now), 0)
}

// devyreRefusal is the refusal a request that no candidate takes ends with, as the summary
// decides it (the limit, else reconnecting); nil leaves upstream's.
func (s devyreLimitSummary) devyreRefusal(model, provider string, now time.Time, cause error) error {
	if provider == "mixed" {
		provider = ""
	}
	if s.refusedAsLimit() {
		return newModelCooldownErrorWithCause(model, provider, max(s.firstHoldEnds.Sub(now), 0), cause)
	}
	if s.refusedAsReconnecting() {
		return &accountsReconnectingError{model: model, provider: provider, retryIn: s.backIn(now), refused: s.refused == s.reconnecting, cause: cause}
	}
	return nil
}

// DevyreModelCooldownLeft is how long the hold behind err lasts, when err is the model cooldown: the
// refusal of a request every credential for which is held for a limit (or the one it is pinned to).
func DevyreModelCooldownLeft(err error) (time.Duration, bool) {
	var cooldown *modelCooldownError
	if !errors.As(err, &cooldown) || cooldown == nil {
		return 0, false
	}
	return cooldown.resetIn, true
}

// reconnectingTryFloor is when a reconnecting candidate whose refresh is due now is said to be
// tried: the refresh loop takes it within seconds.
const reconnectingTryFloor = 5 * time.Second

// devyreReconnecting reports whether auth is out only until the router renews its access token
// by itself, and when it next tries: its token ran out, its sign-in has not ended, and its
// refresh is to come (a passing failure's next try, or now for one due).
func devyreReconnecting(auth *Auth, now time.Time) (time.Time, bool) {
	if auth == nil || auth.Disabled || auth.Status == StatusDisabled || !RenewsAccessToken(auth) || hasUnauthorizedAuthFailure(auth) {
		return time.Time{}, false
	}
	expires, ok := auth.AccessTokenExpirationTime()
	if !ok || expires.IsZero() || expires.After(now) {
		return time.Time{}, false
	}
	if auth.NextRefreshAfter.After(now) {
		return auth.NextRefreshAfter, true
	}
	return now.Add(reconnectingTryFloor), true
}

// accountsReconnectingError refuses a request every candidate of which is reconnecting
// (devyreLimitSummary.refusedAsReconnecting): 503 accounts_reconnecting, Retry-After at the first
// try. A passing refusal, never a server error: a client may send it again then.
type accountsReconnectingError struct {
	model    string
	provider string
	retryIn  time.Duration
	// Every reconnecting candidate is one the provider's API refuses (`accounts_refused`): said as
	// that, never as an access token run out, which a turn the refusal ended said in its words (the
	// attack on round 4's next fixes).
	refused bool
	cause   error
}

func (e *accountsReconnectingError) retrySeconds() int {
	return max(int(math.Ceil(e.retryIn.Seconds())), 1)
}

func (e *accountsReconnectingError) Error() string {
	why := "its access token ran out and the router renews it"
	if e.refused {
		why = "the provider refuses its requests, accounts_refused"
	}
	message := fmt.Sprintf("accounts_reconnecting: every account for this request is reconnecting (%s); the next try is in %ds", why, e.retrySeconds())
	body := map[string]any{
		"code":          "accounts_reconnecting",
		"message":       message,
		"retry_seconds": e.retrySeconds(),
	}
	if e.refused {
		body["reason"] = "accounts_refused"
	}
	if e.model != "" {
		body["model"] = e.model
	}
	if e.provider != "" {
		body["provider"] = e.provider
	}
	data, err := json.Marshal(map[string]any{"error": body})
	if err != nil {
		return fmt.Sprintf(`{"error":{"code":"accounts_reconnecting","message":%q}}`, message)
	}
	return string(data)
}

func (e *accountsReconnectingError) Unwrap() error { return e.cause }

func (e *accountsReconnectingError) StatusCode() int { return http.StatusServiceUnavailable }

func (e *accountsReconnectingError) Headers() http.Header {
	headers := safeRetryAfterHeader(time.Duration(e.retrySeconds()) * time.Second)
	headers.Set("Content-Type", "application/json")
	return headers
}

// devyreLimitOf summarizes the conductor's candidates for a request of routeModel.
func (m *Manager) devyreLimitOf(auths []*Auth, routeModel string, now time.Time) devyreLimitSummary {
	var summary devyreLimitSummary
	for _, candidate := range auths {
		model := m.selectionModelForAuth(candidate, routeModel)
		blocked, reason, next := isAuthBlockedForModel(candidate, model, now)
		summary.add(candidate, model, blocked, reason, next, now)
	}
	return summary
}

// devyreLimitLocked summarizes the shard's candidates (those predicate keeps) as the scheduler
// holds them, at now.
func (m *modelScheduler) devyreLimitLocked(predicate func(*scheduledAuth) bool, now time.Time) devyreLimitSummary {
	var summary devyreLimitSummary
	if m == nil {
		return summary
	}
	for _, entry := range m.entries {
		if predicate != nil && !predicate(entry) {
			continue
		}
		if entry == nil || entry.auth == nil {
			summary.total++
			continue
		}
		switch entry.state {
		case scheduledStateReady:
			summary.add(entry.auth, m.modelKey, false, blockReasonNone, time.Time{}, now)
		case scheduledStateCooldown:
			summary.add(entry.auth, m.modelKey, true, blockReasonCooldown, entry.nextRetryAt, now)
		case scheduledStateDisabled:
			summary.add(entry.auth, m.modelKey, true, blockReasonDisabled, time.Time{}, now)
		default:
			summary.add(entry.auth, m.modelKey, true, blockReasonOther, entry.nextRetryAt, now)
		}
	}
	return summary
}

// devyreLimitOverSignIn is what a request whose every try failed ends with, in place of its last
// error, when that error refused a sign-in (a 401, an invalid grant) while every account is held
// for a limit, reconnecting or signed out: the refusal the router gives such a request it tries
// nobody for (`errPick` is then its model cooldown or reconnecting refusal), else the one the
// accounts it tried, as they stand now, give (devyreRefusal). Upstream ends
// it with the last error, so a request that met a signed-out account last, as every request does
// once that account's 30-minute retry comes up while the rest are held, ended as a refused
// sign-in: Claude Code said it could not authenticate, and a session waiting for usage stopped
// waiting. Nil leaves the last error as it is: a limit's own refusal (it carries the provider's
// reset), or any other failure. Not for Home's rounds, which time their own retries.
func (m *Manager) devyreLimitOverSignIn(homeMode bool, last, errPick error, tried map[string]struct{}, routeModel string) error {
	if homeMode || last == nil || !(isUnauthorizedError(last) || isInvalidGrantErrorMessage(last.Error())) {
		return nil
	}
	var cooldown *modelCooldownError
	if errors.As(errPick, &cooldown) && cooldown != nil {
		return errPick
	}
	var reconnecting *accountsReconnectingError
	if errors.As(errPick, &reconnecting) && reconnecting != nil {
		return errPick
	}
	if len(tried) == 0 {
		return nil
	}
	m.mu.RLock()
	auths := make([]*Auth, 0, len(tried))
	for id := range tried {
		if auth := m.auths[id]; auth != nil {
			auths = append(auths, auth)
		}
	}
	m.mu.RUnlock()
	now := time.Now()
	return m.devyreLimitOf(auths, routeModel, now).devyreRefusal(routeModel, "", now, last)
}

// DevyreSignedOut reports whether the provider refused the credential's sign-in, as its last error
// says (a 401 or an invalid grant): an account's model lookup refused for it then answers that it
// has no models of its own (sdk/cliproxy devyreDefinitiveRefusal). Not while the refusal is the
// API's of an access token the router tries again (devyreAPIRefusalHold): a lookup's 401 then
// leaves the list as it was.
func DevyreSignedOut(auth *Auth) bool { return devyreSignedOut(auth, "") }

// devyreSignedOut reports whether the provider refused the sign-in of the credential, for it or
// for model: its last error, or the model's, is a 401 or an invalid grant, and no passing refusal
// of its access token the router tries again.
func devyreSignedOut(auth *Auth, model string) bool {
	if auth == nil {
		return false
	}
	now := time.Now()
	// A long-lived token whose sign-in ended (past its end, revoked) serves nothing more.
	if LongLived(auth) && signInStatusAt(auth, now).State == SignInEnded {
		return true
	}
	if _, passing := devyreAPIRefusalHold(auth, model, now); passing {
		return false
	}
	if devyreSignInRefused(auth.LastError) {
		return true
	}
	key := canonicalModelKey(model)
	if key == "" {
		return false
	}
	for stateModel, state := range auth.ModelStates {
		if state != nil && canonicalModelKey(stateModel) == key && devyreSignInRefused(state.LastError) {
			return true
		}
	}
	return false
}

func devyreSignInRefused(err *Error) bool {
	return err != nil && (err.StatusCode() == http.StatusUnauthorized ||
		strings.EqualFold(strings.TrimSpace(err.Code), "unauthorized") || isInvalidGrantResultError(err))
}
