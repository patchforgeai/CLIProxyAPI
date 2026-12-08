package auth

// devyre: what a failed refresh does to the credential (devyre_sign_in.go; devyre/README.md, "A
// sign-in's life"). Upstream retried an invalid_grant every 1 to 30 minutes for good (Machine's
// log: 1,090 replays of four dead Claude tokens over nine days) and called every other failure
// with an expired access token "token expired", which the app read as signed out while the
// router tried again in 5 minutes.

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	log "github.com/sirupsen/logrus"
)

const (
	// The next try after a refresh that never reached the server: seconds, growing to minutes.
	unreachableBackoffBase = 10 * time.Second
	unreachableBackoffMax  = 5 * time.Minute
	// The least and the most a 429 delays the credential's next refresh: its Retry-After within
	// these (tokenrefresh holds the provider as long, up to the same hour), or where none is known
	// (a provider whose refresh tokenrefresh does not send), a minute doubling with each failure in
	// a row. Its access token's end comes first: a last try goes before it ends
	// (tokenrefresh.LastTryLead; applyRefreshFailure). Before round 16 of Anvil's convenience audit
	// (A2) the wait was cut to 5 minutes, and a 429 without a Retry-After waited a minute every time.
	rateLimitedBackoffMin = time.Minute
	rateLimitedBackoffMax = time.Hour
	// maxUntypedAnswer bounds what is kept of the error of a refresh tokenrefresh did not send.
	maxUntypedAnswer = 200
)

// refreshOutcome is what a failed refresh means for the sign-in.
type refreshOutcome struct {
	kind   tokenrefresh.Kind
	answer string
	wait   time.Duration
	// said: the provider named wait itself, a 429's Retry-After (tokenrefresh.Failure.Said).
	said bool
	// status is the token endpoint's HTTP status; 0 where no answer came, or none is known.
	status int
	// words are the OAuth error the endpoint gave, what names a run of its refusals
	// (noteRefreshRefusal): its code, so a description that carries a request's own id or a time
	// never starts the run again at each try; "" where it gave none, a description alone included.
	words string
}

// refreshOutcomeOf reads a refresh error: a tokenrefresh.Failure says it all; another provider's
// error is read by its text, an invalid grant or a 401 refusing the sign-in for good.
func refreshOutcomeOf(err error) refreshOutcome {
	if failure, ok := tokenrefresh.AsFailure(err); ok {
		return refreshOutcome{
			kind:   failure.Kind,
			answer: failure.Answer(),
			wait:   failure.Wait,
			said:   failure.Said,
			status: failure.Status,
			words:  refusalWords(failure),
		}
	}
	answer := tokenrefresh.Cut(safeErrorDiagnosticForLog(err), maxUntypedAnswer)
	status := statusCodeFromError(err)
	switch {
	case isInvalidGrantError(err) || isUnauthorizedError(err):
		return refreshOutcome{kind: tokenrefresh.KindRefused, answer: answer, status: status}
	case status == http.StatusTooManyRequests:
		wait := time.Duration(0)
		if retryAfter := retryAfterFromError(err); retryAfter != nil {
			wait = *retryAfter
		}
		return refreshOutcome{kind: tokenrefresh.KindRateLimited, answer: answer, wait: wait, said: wait > 0, status: status}
	default:
		// Whether the request left is not known: it may have spent the token.
		return refreshOutcome{kind: tokenrefresh.KindLost, answer: answer, status: status}
	}
}

// passingRefreshBackoff is how long a credential waits for its next refresh after its
// failures-th passing failure in a row: seconds after one that never reached the server,
// growing to minutes; what the provider asked after a 429, at least a minute and at most an hour
// (a minute doubling with each failure in a row where it is not known); 5 minutes after the rest.
func passingRefreshBackoff(outcome refreshOutcome, failures int) time.Duration {
	switch outcome.kind {
	case tokenrefresh.KindUnreachable:
		backoff := unreachableBackoffBase
		for i := 1; i < failures && backoff < unreachableBackoffMax; i++ {
			backoff *= 2
		}
		return min(backoff, unreachableBackoffMax)
	case tokenrefresh.KindRateLimited:
		wait := outcome.wait
		if wait <= 0 {
			wait = rateLimitedBackoffMin
			for i := 1; i < failures && wait < rateLimitedBackoffMax; i++ {
				wait *= 2
			}
		}
		return min(max(wait, rateLimitedBackoffMin), rateLimitedBackoffMax)
	default:
		return refreshFailureBackoff
	}
}

// nextTryBeforeEnd keeps a credential's next try (nextTry) from running its access token out
// (ending at ends) untried: one last try goes LastTryLead before it ends, which a 429's hold on
// the provider lets through (tokenrefresh.WithAccessEnds). Where that moment has passed already
// (the failure was that last try), a 429's wait stands, and any other failure is tried again as
// the token ends at the latest, as before round 16 of Anvil's convenience audit (A2).
func nextTryBeforeEnd(nextTry, ends, now time.Time, kind tokenrefresh.Kind) time.Time {
	last := ends.Add(-tokenrefresh.LastTryLead)
	switch {
	case !nextTry.After(last):
		return nextTry
	case last.After(now):
		return last
	case kind == tokenrefresh.KindRateLimited || !nextTry.After(ends):
		return nextTry
	default:
		return ends
	}
}

// refreshFailure is what applyRefreshFailure did, for the caller to act on once m.mu is free.
type refreshFailure struct {
	reschedule bool
	unschedule bool
	// persist: the token file must say what the refresh found: that the sign-in ended, or since
	// when the token endpoint refuses its refreshes (noteRefreshRefusal).
	persist  *Auth
	from, to SignInStatus
	auth     *Auth
}

// applyRefreshFailure records a failed refresh on the credential current (under m.mu):
//
//   - The provider refused the refresh token for good: the sign-in ended. It is never refreshed
//     again until its tokens change, and the token file says so. An access token the provider
//     rejected, or that has run out, makes it unavailable at once; one that still runs keeps
//     serving until it does.
//   - A passing failure: the sign-in is retrying, tried again by passingRefreshBackoff, once more
//     before the access token runs out while it runs (nextTryBeforeEnd). Without a usable access
//     token the credential is unavailable meanwhile. A refusal of the token endpoint's own (tokenrefresh.Kind.Refuses)
//     is counted toward its run of them, which the token file keeps (noteRefreshRefusal).
//
// A disabled credential stays disabled either way.
func applyRefreshFailure(current *Auth, err error, failedAccessToken string, now time.Time) refreshFailure {
	outcome := refreshOutcomeOf(err)
	result := refreshFailure{from: SignInStatusOf(current), auth: current}
	current.Generation++
	current.UpdatedAt = now

	isDisabled := current.Disabled || current.Status == StatusDisabled
	hasValidAccessToken := current.HasValidAccessToken(now)
	// failedAccessToken is set only when upstream rejected this exact access token. Its expiry
	// time no longer proves it is usable.
	accessTokenRejected := failedAccessToken != "" && authAccessToken(current) == failedAccessToken

	if outcome.kind.Terminal() {
		markSignInEnded(current, outcome, now)
		current.NextRefreshAfter = time.Time{}
		current.RefreshFailures = 0
		// An access token that still runs keeps serving: what keeps the credential from serving
		// (LastError, its status) stays as it is until it runs out.
		switch {
		case isDisabled:
			current.Unavailable = true
			current.Status = StatusDisabled
			current.LastError = refreshErrorFromError(err)
			current.StatusMessage = "disabled (" + signInEndedMessage(outcome.kind) + ")"
		case accessTokenRejected || !hasValidAccessToken:
			// Neither token can recover without a new sign-in: stop selecting the credential
			// until its tokens change, instead of returning the same 401 to clients.
			current.Unavailable = true
			current.Status = StatusError
			current.NextRetryAfter = time.Time{}
			current.LastError = &Error{Code: "unauthorized", Message: err.Error(), HTTPStatus: http.StatusUnauthorized}
			current.StatusMessage = signInEndedMessage(outcome.kind)
		}
		result.unschedule = true
		result.persist = current.Clone()
		result.to = SignInStatusOf(current)
		return result
	}

	current.LastError = refreshErrorFromError(err)
	// Counted by the sign-in's own state, which the same tokens read again keep: the file's
	// first read after a start replaces the credential, RefreshFailures with it.
	// A lost answer a start put back is kept too, though nothing failed before (restoreLostAnswers).
	failures, since, lostAt := 1, now, current.devyreSignIn.lostAt
	if retry := current.devyreSignIn; retry.active() {
		failures, since = retry.failures+1, retry.since
	}
	if outcome.kind == tokenrefresh.KindLost && lostAt.IsZero() {
		lostAt = now
	}
	current.RefreshFailures = failures
	current.devyreSignIn = signInRetry{reason: outcome.kind, answer: outcome.answer, since: since, failures: failures, lostAt: lostAt}
	if outcome.kind == tokenrefresh.KindRateLimited && outcome.said && outcome.wait > 0 {
		// The provider named until when (a Retry-After), which the listing says as its own: the
		// next try may come sooner (a last try before the access token ends) or later (an hour at
		// most), and where it named none the next try is the router's own pause (round 17 of
		// Anvil's convenience audit, A2's review: a supervising app said "asked to wait until" of
		// a time the provider never gave).
		current.devyreSignIn.askedUntil = now.Add(outcome.wait)
	}
	if noteRefreshRefusal(current, outcome, now) {
		result.persist = current.Clone()
	}
	nextTry := now.Add(passingRefreshBackoff(outcome, failures))
	if ends, ok := lostAnswerEnds(current); ok && ends.After(now) {
		// A lost answer's token is tried again while the provider may still take it, through any
		// 429's hold (tokenrefresh.LostAnswerTriesBy): a provider that gives a spent token a while,
		// as ChatGPT's does by OpenAI's word, answers it there, and none later. Once that while
		// has passed the tries go as before.
		nextTry = nextTryBeforeEnd(nextTry, ends, now, outcome.kind)
	}
	switch {
	case isDisabled:
		current.Unavailable = true
		current.Status = StatusDisabled
		if current.StatusMessage == "" {
			current.StatusMessage = "disabled"
		}
	case hasValidAccessToken:
		// It still serves: its status stays as it is, and its last try comes before it runs out.
		if exp, ok := current.AccessTokenExpirationTime(); ok && !exp.IsZero() {
			nextTry = nextTryBeforeEnd(nextTry, exp, now, outcome.kind)
		}
	default:
		current.Unavailable = true
		current.Status = StatusError
		current.StatusMessage = signInRetryingMessage(outcome.kind)
	}
	current.NextRefreshAfter = nextTry
	result.reschedule = true
	result.to = SignInStatusOf(current)
	return result
}

// logSignInChange says, at info, each change of how a credential's sign-in stands: into and out
// of retrying and ended, with the step that changed it, why, the provider's answer, and the
// next try.
func logSignInChange(auth *Auth, step string, from, to SignInStatus) {
	if auth == nil || (from.State == to.State && from.Reason == to.Reason) {
		return
	}
	fields := signInLogFields(auth)
	fields["step"] = step
	fields["from"] = signInStateWord(from.State)
	fields["to"] = signInStateWord(to.State)
	switch to.State {
	case SignInEnded:
		fields["reason"] = string(to.Reason)
		fields["answer"] = to.Answer
		if step == "request" {
			// A long-lived token the API ended (devyreEndLongLivedSignIn): nothing refreshes it.
			log.WithFields(fields).Infof("sign-in of %s ended: the API ended its long-lived token (%s: %s), never tried again until it is signed in again", signInName(auth), to.Reason, to.Answer)
			return
		}
		log.WithFields(fields).Infof("sign-in of %s ended: the provider refused its refresh token (%s), never refreshed again until it is signed in again", signInName(auth), to.Answer)
	case SignInRetrying:
		fields["reason"] = string(to.Reason)
		fields["answer"] = to.Answer
		fields["next_try"] = to.NextTryAt.UTC().Format(time.RFC3339)
		log.WithFields(fields).Infof("sign-in of %s retrying: its refresh failed (%s: %s), next try at %s", signInName(auth), to.Reason, to.Answer, to.NextTryAt.UTC().Format(time.RFC3339))
	default:
		if !from.Since.IsZero() {
			fields["for"] = time.Since(from.Since).Round(time.Second).String()
		}
		fields["reason"] = string(from.Reason)
		log.WithFields(fields).Infof("sign-in of %s refreshed again, after %s", signInName(auth), signInStateWord(from.State))
	}
}

// logSignInEnd says, at info, when a refresh's answers moved (or first gave) the end of the
// sign-in.
func logSignInEnd(before, after *Auth) {
	was, hadEnd := SignInEndsAt(before)
	now, hasEnd := SignInEndsAt(after)
	if !hasEnd || (hadEnd && was.Equal(now)) {
		return
	}
	fields := signInLogFields(after)
	fields["ends_at"] = now.UTC().Format(time.RFC3339)
	log.WithFields(fields).
		Infof("sign-in of %s ends at %s, as its token answers say", signInName(after), now.UTC().Format(time.RFC3339))
}

// logRefreshed says, at info, each refresh that gave new tokens (devyre/README.md, "What the log
// says"): when the next one is due, when the new access token runs out, and the end of the
// sign-in the answer gave (answered, RFC 3339; empty when it gave none), which is how an end is
// learned for a sign-in that kept none (tokenrefresh.EndAfterAnswers). Before, a routine refresh
// left only the watcher's "auth file changed" at info, and no answer's end was written anywhere.
func logRefreshed(auth *Auth, answered string, now time.Time) {
	if auth == nil {
		return
	}
	fields := signInLogFields(auth)
	fields["step"] = "refresh"
	message := "sign-in of " + signInName(auth) + " refreshed"
	if due, ok := nextRefreshCheckAt(now, auth, 0); ok {
		fields["next_due"] = due.UTC().Format(time.RFC3339)
		message += ", next due " + due.UTC().Format(time.RFC3339)
	}
	if expires, ok := auth.AccessTokenExpirationTime(); ok && !expires.IsZero() {
		fields["access_expires_at"] = expires.UTC().Format(time.RFC3339)
	}
	if answered != "" {
		fields["answered_end"] = answered
	}
	if ends, ok := SignInEndsAt(auth); ok {
		fields["ends_at"] = tokenrefresh.FormatEnd(ends)
	}
	log.WithFields(fields).Info(message)
}

// signInLogFields names a credential in the sign-in lines (devyre/README.md, "What the log
// says"): by its provider and its index (auth_index, a hash of its file's path), never by its ID,
// the token file's name, which holds the account's address. Anvil's server logs the same index
// beside its own id of the account (authIndex), so the two logs join, and neither names an
// address. The index is read, never assigned here: the line may be of a copy another goroutine
// reads.
func signInLogFields(auth *Auth) log.Fields {
	return log.Fields{"auth_index": auth.SignInIndex(), "provider": auth.Provider}
}

// signInName names a credential in a sign-in line's words as its fields do: "claude
// 3f9a61c0e4b2d817", its provider and its index.
func signInName(auth *Auth) string {
	return auth.Provider + " " + auth.SignInIndex()
}

// SignInIndex is the credential's index as the sign-in lines name it (auth_index, a hash of its
// file's path, which holds no address): its own where one is assigned, else the one it would be
// given, read and never assigned, since the line may be of a copy another goroutine reads.
func (a *Auth) SignInIndex() string {
	if index := strings.TrimSpace(a.Index); index != "" {
		return index
	}
	return stableAuthIndex(a.indexSeed())
}

// signInFieldsOf names the credential `id` in a sign-in line, as signInLogFields and signInName
// do, where only its ID is at hand (a shutdown's): as one no longer registered, by no name, when
// it is gone.
func (m *Manager) signInFieldsOf(id string) (log.Fields, string) {
	if auth, ok := m.GetByID(id); ok && auth != nil {
		return signInLogFields(auth), signInName(auth)
	}
	return log.Fields{}, "a credential no longer registered"
}

func signInStateWord(state SignInState) string {
	if state == SignInFine {
		return "fine"
	}
	return string(state)
}

// persistSignIn writes what a refresh found of the sign-in to the token file: that it ended, so a
// restart never sends the dead refresh token again; or since when the token endpoint refuses its
// refreshes, so the hours a supervising app counts go on across restarts.
func (m *Manager) persistSignIn(ctx context.Context, auth *Auth) {
	if auth == nil {
		return
	}
	if errPersist := m.persist(ctx, auth); errPersist != nil {
		log.WithFields(signInLogFields(auth)).Warnf("could not write how the sign-in of %s stands: %v", signInName(auth), errPersist)
	}
}

// refusalWords are what names a run of the token endpoint's refusals (refreshOutcome.words): the
// OAuth error's code. A description with no code names none: it may carry a request's own id or a
// time, and named by it, a run whose every refusal says it anew never lasted hours (round 14's
// second review); such refusals are one run with the wordless, whatever their status.
func refusalWords(failure *tokenrefresh.Failure) string {
	return strings.TrimSpace(failure.Code)
}
