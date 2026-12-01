package auth

// devyre: a sign-in's life (devyre/README.md, "A sign-in's life").
//
// Claude ends a sign-in about four weeks after it was made, at a time its token answer gives
// (refresh_token_expires_in), and refreshing never moves that time later. The credential keeps
// that end in its token file, the earlier of the kept and the new one at each refresh, and a new
// sign-in replaces it: the key is a token payload key (IsAuthTokenPayloadKey), which a new
// sign-in never takes from the file it replaces. One refresh's answer tells nothing of a sign-in
// made before ends were kept: it may give a fresh lifetime rather than what is left, so it only
// ever moves a kept end earlier (Claude Code's rule), and nothing infers one from a file's times
// (they survive a new sign-in on Windows and macOS). Two answers do: the file holds the end the
// last answer gave and when (MetadataSignInEndAnswered), and an answer at least an hour later
// that gives the same end within a minute says what is left of the sign-in, which is kept from
// then on (tokenrefresh.EndAfterAnswers).
//
// A refresh the provider refused for good (tokenrefresh.Kind.Terminal: Claude's "Refresh token
// expired", OpenAI's refresh_token_expired, _reused and _invalidated, any other invalid_grant or
// 401) ends the sign-in: the credential is never refreshed again until its tokens change (a new
// sign-in, or another writer of its file), the token file keeps that it ended (so a restart does
// not send the dead token again), and an access token that has not run out keeps serving until
// it does. A refresh that failed in passing (the network, a timeout, a 429, a 5xx, a Cloudflare
// page) is retrying: tried again at a time that depends on why, its access token serving while
// it lasts.
//
// An access token the provider's API refused (a 401) while the refreshes are fine is retrying too,
// as a supervising app is told it (SignInListedStatusOf): upstream holds such a credential 30
// minutes and tries it again (conductor_cooldown.go), and nothing of the sign-in ended. Listed as
// nothing at all before (2026-12-01), it read as signed out wherever the status text was read.

import (
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
)

const (
	// MetadataSignInEndsAt is the token file's key for when the sign-in ends (RFC 3339).
	MetadataSignInEndsAt = "refresh_token_expires_at"
	// MetadataSignInEnded is the token file's key for a sign-in its provider ended: an object
	// with why (`reason`, a tokenrefresh.Kind), the provider's answer (`answer`) and when (`at`).
	MetadataSignInEnded = "sign_in_ended"
	// MetadataSignInEndAnswered is the token file's key for the end a refresh's answer gave while
	// none was kept, and when that answer came: an object with `end` and `at` (RFC 3339), which
	// the next answer is held against (tokenrefresh.EndAfterAnswers).
	MetadataSignInEndAnswered = "sign_in_end_answered"
)

// SignInEndsAt is when the credential's sign-in ends, and whether an answer said.
func SignInEndsAt(auth *Auth) (time.Time, bool) {
	return tokenrefresh.ParseEnd(authMetadataString(auth, MetadataSignInEndsAt))
}

// NoteSignInEnd keeps the end a refresh answered with (RFC 3339, empty when the answer gave
// none) by tokenrefresh.EndAfterAnswers: the earlier of the kept one and it; without a kept one,
// the end two answers an hour or more apart agree on, the last answer held meanwhile. The answer's
// end is noted for the refresh's log line either way.
func NoteSignInEnd(auth *Auth, answered string) {
	noteSignInEndAt(auth, answered, time.Now())
}

func noteSignInEndAt(auth *Auth, answered string, at time.Time) {
	if auth == nil {
		return
	}
	auth.devyreAnsweredEnd = answered
	end, held := tokenrefresh.EndAfterAnswers(authMetadataString(auth, MetadataSignInEndsAt), signInEndAnswered(auth), answered, at)
	if auth.Metadata == nil {
		auth.Metadata = make(map[string]any)
	}
	if end != "" {
		auth.Metadata[MetadataSignInEndsAt] = end
	}
	if held == (tokenrefresh.EndAnswered{}) {
		delete(auth.Metadata, MetadataSignInEndAnswered)
	} else {
		auth.Metadata[MetadataSignInEndAnswered] = map[string]any{"end": held.End, "at": held.At}
	}
}

// signInEndAnswered reads the answer the token file holds the next one against.
func signInEndAnswered(auth *Auth) tokenrefresh.EndAnswered {
	if auth == nil || auth.Metadata == nil {
		return tokenrefresh.EndAnswered{}
	}
	raw, ok := auth.Metadata[MetadataSignInEndAnswered].(map[string]any)
	if !ok {
		return tokenrefresh.EndAnswered{}
	}
	end, _ := raw["end"].(string)
	at, _ := raw["at"].(string)
	return tokenrefresh.EndAnswered{End: end, At: at}
}

// SignInState is how a credential's sign-in stands, by its refreshes.
type SignInState string

const (
	// SignInFine: the last refresh worked, or none has failed.
	SignInFine SignInState = ""
	// SignInRetrying: the last refresh failed in passing; it is tried again at NextTryAt.
	SignInRetrying SignInState = "retrying"
	// SignInEnded: the provider ended the sign-in; only new tokens bring it back.
	SignInEnded SignInState = "ended"
)

// SignInStatus is what a credential's refreshes said of its sign-in.
type SignInStatus struct {
	State SignInState
	// Reason is why (the failure's tokenrefresh.Kind); empty while fine.
	Reason tokenrefresh.Kind
	// Answer is the provider's answer in a few words; never a token.
	Answer string
	// Since is when the state began.
	Since time.Time
	// NextTryAt is when a retrying sign-in is refreshed again.
	NextTryAt time.Time
}

// signInRetry is a credential's passing refresh failure, in memory (Auth.devyreSignIn).
type signInRetry struct {
	reason   tokenrefresh.Kind
	answer   string
	since    time.Time
	failures int
}

func (r signInRetry) active() bool { return r.reason != "" }

// SignInStatusOf is how auth's sign-in stands.
func SignInStatusOf(auth *Auth) SignInStatus {
	if auth == nil {
		return SignInStatus{}
	}
	if ended, ok := signInEnded(auth); ok {
		return ended
	}
	if retry := auth.devyreSignIn; retry.active() {
		return SignInStatus{State: SignInRetrying, Reason: retry.reason, Answer: retry.answer, Since: retry.since, NextTryAt: auth.NextRefreshAfter}
	}
	return SignInStatus{}
}

// SignInReasonUnauthorized is the listed reason of a credential whose access token the provider's
// API refused (a 401) while its refreshes are fine: not a refresh's kind (tokenrefresh.Kind), and
// never terminal. The router tries it again at its next try, refreshing it first.
const SignInReasonUnauthorized tokenrefresh.Kind = "unauthorized"

// maxAPIRefusalAnswer bounds what is listed of the API's answer to a refused access token.
const maxAPIRefusalAnswer = 200

// SignInListedStatusOf is how auth's sign-in stands as a supervising app is told it at now (the
// v8 listing's sign_in): SignInStatusOf, and one whose refreshes are fine but whose access token
// the provider's API refused, which upstream holds back until its next try, as retrying with that
// try (SignInReasonUnauthorized). An API's 401 for one model while the others serve holds the
// credential for that model alone, and is not listed.
func SignInListedStatusOf(auth *Auth, now time.Time) SignInStatus {
	status := SignInStatusOf(auth)
	if status.State != SignInFine || auth == nil {
		return status
	}
	refused := auth.LastError
	if refused == nil || !auth.Unavailable || !auth.NextRetryAfter.After(now) ||
		(refused.StatusCode() != http.StatusUnauthorized && !strings.EqualFold(strings.TrimSpace(refused.Code), "unauthorized")) {
		return status
	}
	answer := logging.SafeDiagnosticForLog(refused.Message)
	if len(answer) > maxAPIRefusalAnswer {
		answer = answer[:maxAPIRefusalAnswer] + "…"
	}
	return SignInStatus{State: SignInRetrying, Reason: SignInReasonUnauthorized, Answer: answer, NextTryAt: auth.NextRetryAfter}
}

// RenewsAccessToken reports whether the router renews auth's access token by itself, as it runs
// out: an OAuth credential with a refresh token whose sign-in has not ended. A supervising app
// says "refreshing" of one whose token ran out only then.
func RenewsAccessToken(auth *Auth) bool {
	return auth != nil && auth.AuthKind() != AuthKindAPIKey && authHasRefreshCredential(auth) && !hasEndedSignIn(auth)
}

// signInEnded reads the ended sign-in the token file keeps.
func signInEnded(auth *Auth) (SignInStatus, bool) {
	if auth == nil || auth.Metadata == nil {
		return SignInStatus{}, false
	}
	raw, ok := auth.Metadata[MetadataSignInEnded].(map[string]any)
	if !ok {
		return SignInStatus{}, false
	}
	text := func(key string) string {
		value, _ := raw[key].(string)
		return value
	}
	reason := tokenrefresh.Kind(text("reason"))
	if !reason.Terminal() {
		reason = tokenrefresh.KindRefused
	}
	since, _ := tokenrefresh.ParseEnd(text("at"))
	return SignInStatus{State: SignInEnded, Reason: reason, Answer: text("answer"), Since: since}, true
}

// hasEndedSignIn reports whether the provider ended auth's sign-in: never refreshed again.
func hasEndedSignIn(auth *Auth) bool {
	_, ended := signInEnded(auth)
	return ended
}

func markSignInEnded(auth *Auth, outcome refreshOutcome, now time.Time) {
	if auth.Metadata == nil {
		auth.Metadata = make(map[string]any)
	}
	auth.Metadata[MetadataSignInEnded] = map[string]any{
		"reason": string(outcome.kind),
		"answer": outcome.answer,
		"at":     tokenrefresh.FormatEnd(now),
	}
	auth.devyreSignIn = signInRetry{}
}

// clearSignInState forgets what failed refreshes said: the sign-in works again.
func clearSignInState(auth *Auth) {
	if auth == nil {
		return
	}
	delete(auth.Metadata, MetadataSignInEnded)
	auth.devyreSignIn = signInRetry{}
}

// signInEndedMessage is the status message of a sign-in its provider ended, by why.
func signInEndedMessage(kind tokenrefresh.Kind) string {
	switch kind {
	case tokenrefresh.KindEnded:
		return "sign-in ended by the provider (time limit)"
	case tokenrefresh.KindReused:
		return "sign-in ended by the provider (refresh token reused)"
	case tokenrefresh.KindRevoked:
		return "sign-in ended by the provider (revoked)"
	case tokenrefresh.KindOnHold:
		return "sign-in ended by the provider (account on hold)"
	default:
		return "sign-in ended by the provider (refresh token refused)"
	}
}

// signInRetryingMessage is the status message of a credential without a usable access token
// whose refresh failed in passing.
func signInRetryingMessage(kind tokenrefresh.Kind) string {
	return "refresh retrying (" + string(kind) + ")"
}

// devyreKeepSignInState carries what existing's refreshes said over to its replacement with the
// same tokens (a file the watcher read again, the router's own write of it): a passing failure,
// and a sign-in the provider refused for good, which the file alone does not say in full. New
// tokens (a new sign-in) are a new chance, and take none of it.
func devyreKeepSignInState(existing, replacement *Auth) {
	if existing == nil || replacement == nil {
		return
	}
	if !replacement.devyreSignIn.active() {
		replacement.devyreSignIn = existing.devyreSignIn
	}
	if hasUnauthorizedAuthFailure(existing) && !hasUnauthorizedAuthFailure(replacement) {
		replacement.Unavailable = existing.Unavailable
		replacement.Status = existing.Status
		replacement.StatusMessage = existing.StatusMessage
		replacement.LastError = cloneError(existing.LastError)
		replacement.NextRefreshAfter = existing.NextRefreshAfter
		replacement.NextRetryAfter = existing.NextRetryAfter
	}
}
