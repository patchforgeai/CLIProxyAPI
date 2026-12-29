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
// as a supervising app is told it (SignInListedStatusOf), and as the router's own refusals and
// model lookups read it (devyreAPIRefusalHold): upstream holds such a credential 30 minutes and
// tries it again (conductor_cooldown.go), refreshing it first, and nothing of the sign-in ended.
// Listed as nothing at all before (2026-12-01), it read as signed out wherever the status text was
// read. One the router keeps meeting (the API refused a just-refreshed token at two tries in a row:
// apiRefusals) is listed as a state of its own, refusing, with the API's answer and since when:
// still a passing refusal, tried again at each next try and cleared by a request that works. Never
// ended: a provider's incident that outlasts the hold refuses every account's token, and nothing
// of a sign-in ended (the round before listed it as ended after two tries, which made such an
// incident a sign-out of every account). Only the provider's own answer to a refresh ends one.

import (
	"context"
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
	// SignInRefusing: its refreshes are fine, but the provider's API refused a just-refreshed access
	// token at apiRefusalsKept tries in a row; tried again at each next try (refreshing first), and
	// cleared by a request that works. A passing state, never an ended one.
	SignInRefusing SignInState = "refusing"
)

// SignInCauseAnswerLost is the cause of a sign-in that ended after the answer to its last refresh
// was lost: on the wire, or by a router that ended before it reached the token file
// (devyre_refresh_journal.go). Signing in again is the fix all the same; the cause says why.
const SignInCauseAnswerLost = "answer_lost"

// SignInStatus is what a credential's refreshes said of its sign-in.
type SignInStatus struct {
	State SignInState
	// Reason is why (the failure's tokenrefresh.Kind); empty while fine.
	Reason tokenrefresh.Kind
	// Cause is what led to an ended sign-in where it is known (SignInCauseAnswerLost).
	Cause string
	// Answer is the provider's answer in a few words; never a token.
	Answer string
	// Since is when the state began.
	Since time.Time
	// NextTryAt is when a retrying sign-in is refreshed again.
	NextTryAt time.Time
	// AskedUntil is, for one retrying on a 429 (Reason tokenrefresh.KindRateLimited), until when
	// the provider asked to be left alone where it named the time (a Retry-After, an hour at
	// most); zero where it named none, and the next try is the router's own pause.
	AskedUntil time.Time
}

// signInRetry is a credential's passing refresh failure, in memory (Auth.devyreSignIn).
type signInRetry struct {
	reason   tokenrefresh.Kind
	answer   string
	since    time.Time
	failures int
	// askedUntil: the provider named until when to wait, at a 429 (SignInStatus.AskedUntil).
	askedUntil time.Time
	// lostAt: when a refresh with the credential's refresh token lost its answer, the provider
	// perhaps having spent the token; kept through the failures after it until one is answered.
	// Its next tries go within tokenrefresh.LostAnswerTriesBy of it (lostAnswerEnds).
	lostAt time.Time
}

// lostAnswerEnds is until when the refresh token of auth's refresh whose answer was lost may still
// be taken (tokenrefresh.LostAnswerTriesBy after it); false where none was lost.
func lostAnswerEnds(auth *Auth) (time.Time, bool) {
	if auth == nil || auth.devyreSignIn.lostAt.IsZero() {
		return time.Time{}, false
	}
	return auth.devyreSignIn.lostAt.Add(tokenrefresh.LostAnswerTriesBy), true
}

// refreshEnds are the moments by which a refresh of a credential goes whatever holds it, each its
// last try tokenrefresh.LastTryLead before it: its access token's end, and the end of the while in
// which its provider may still take a lost answer's token (lostAnswerEnds). A 429's hold on the
// provider lets the refresh through at either (context), and the journal's hold sends it
// unjournaled at the first (journalBeforeSend): the two holds read the same moments (round 17 of
// Anvil's convenience audit, A3's review: the journal's held a lost answer's token until its
// access token's last moment, hours past the provider's while).
type refreshEnds struct {
	// access is when the access token ends; zero where none is known.
	access time.Time
	// lost is when the while for a lost answer's token ends; zero where none was lost.
	lost time.Time
}

// refreshEndsOf reads auth's refreshEnds.
func refreshEndsOf(auth *Auth) refreshEnds {
	var ends refreshEnds
	if auth == nil {
		return ends
	}
	if at, ok := auth.AccessTokenExpirationTime(); ok {
		ends.access = at
	}
	if at, ok := lostAnswerEnds(auth); ok {
		ends.lost = at
	}
	return ends
}

// context tells a refresh the moments (tokenrefresh.WithAccessEnds, WithLostAnswerEnds): its last
// try before each goes through a 429's hold on the provider.
func (e refreshEnds) context(ctx context.Context) context.Context {
	if !e.access.IsZero() {
		ctx = tokenrefresh.WithAccessEnds(ctx, e.access)
	}
	if !e.lost.IsZero() {
		ctx = tokenrefresh.WithLostAnswerEnds(ctx, e.lost)
	}
	return ctx
}

// lastHeld is the latest moment at now until which a refresh may be held: LastTryLead before the
// access token's end, or before the lost answer's while ends where that is earlier and still ahead;
// with what that moment is. False where no access token is known.
func (e refreshEnds) lastHeld(now time.Time) (time.Time, string, bool) {
	if e.access.IsZero() {
		return time.Time{}, "", false
	}
	last, what := e.access.Add(-tokenrefresh.LastTryLead), "its access token ends"
	if e.lost.After(now) {
		if lost := e.lost.Add(-tokenrefresh.LastTryLead); lost.Before(last) {
			last, what = lost, "the while for its lost answer's token ends"
		}
	}
	return last, what, true
}

func (r signInRetry) active() bool { return r.reason != "" }

// SignInStatusOf is how auth's sign-in stands.
func SignInStatusOf(auth *Auth) SignInStatus {
	return signInStatusAt(auth, time.Now())
}

// signInStatusAt is how auth's sign-in stands at now: a long-lived token past its end is ended
// (longLivedEnd), whatever its file says yet.
func signInStatusAt(auth *Auth, now time.Time) SignInStatus {
	if auth == nil {
		return SignInStatus{}
	}
	if ended, ok := signInEnded(auth); ok {
		return ended
	}
	if ended, ok := longLivedEnd(auth, now); ok {
		return ended
	}
	if retry := auth.devyreSignIn; retry.active() {
		return SignInStatus{State: SignInRetrying, Reason: retry.reason, Answer: retry.answer, Since: retry.since, NextTryAt: auth.NextRefreshAfter, AskedUntil: retry.askedUntil}
	}
	return SignInStatus{}
}

// SignInReasonUnauthorized is the listed reason of a credential whose access token the provider's
// API refused (a 401) while its refreshes are fine: not a refresh's kind (tokenrefresh.Kind), and
// never terminal. The router tries it again at its next try, refreshing it first.
const SignInReasonUnauthorized tokenrefresh.Kind = "unauthorized"

// maxAPIRefusalAnswer bounds what is listed of the API's answer to a refused access token.
const maxAPIRefusalAnswer = 200

// apiRefusalsKept is how many tries in a row whose just-refreshed token the API refused make a
// refusal one the router keeps meeting (SignInRefusing); apiRefusalTryGap how far apart two
// refusals must be to be two tries, not one request's (a 401, the refresh, the request again).
const (
	apiRefusalsKept  = 2
	apiRefusalTryGap = 10 * time.Minute
)

// apiRefusals is a credential's tries in a row whose access token the provider's API refused: the
// digest of the last token refused, when, how many tries, since when, the API's answer, and whether
// the last refusal held the credential as a whole (not one model of it). In memory: a restart
// tries the credential afresh, though since when it was refused is kept in its file
// (MetadataAPIRefusedSince) for the listing (SignInListedStatusAcrossRestarts).
type apiRefusals struct {
	token  string
	at     time.Time
	since  time.Time
	count  int
	answer string
	whole  bool
}

// devyreNoteAPIRefusal counts a request's result toward the credential's API refusals: one that
// worked clears them; a 401 counts as a try of its own when it refused another token than the last
// one counted (the router refreshed it between) at least apiRefusalTryGap after it. A long-lived
// token is never refreshed, so its next try is the same token again, which counts once that gap
// passed; and one the API says ended or was revoked ends its sign-in (devyreEndLongLivedSignIn).
func devyreNoteAPIRefusal(auth *Auth, result Result, now time.Time) {
	if auth == nil {
		return
	}
	if result.Success {
		auth.devyreAPIRefused = apiRefusals{}
		delete(auth.Metadata, MetadataAPIRefusedSince)
		return
	}
	// A refusal of a token the credential no longer holds (a renewal replaced it while the request
	// was in flight) is no refusal of the one it holds.
	if devyreEndLongLivedSignIn(auth, result, now) || !apiRefused(result.Error) || sentWithAnother(auth, result) {
		return
	}
	token := tokenDigest(authAccessToken(auth))
	last := auth.devyreAPIRefused
	sameTry := token == last.token && !LongLived(auth)
	if last.count > 0 && (sameTry || now.Sub(last.at) < apiRefusalTryGap) {
		return
	}
	since := last.since
	if last.count == 0 {
		// The first refusal in this run: since the one the file kept, where a run before it was
		// refused and nothing has worked since.
		since = now
		if kept, ok := APIRefusedSince(auth); ok && kept.Before(now) {
			since = kept
		}
	}
	auth.devyreAPIRefused = apiRefusals{token: token, at: now, since: since, count: last.count + 1, answer: apiAnswer(result.Error)}
	// Kept in the file only once it is refusing (apiRefusalsKept tries): one refusal alone is a
	// passing one, which a restart need not list (the attack's fourth round).
	if _, ok := APIRefusedSince(auth); !ok && last.count+1 >= apiRefusalsKept {
		if auth.Metadata == nil {
			auth.Metadata = make(map[string]any)
		}
		auth.Metadata[MetadataAPIRefusedSince] = since.UTC().Format(time.RFC3339)
	}
}

// APIRefusedSince is since when the provider's API has refused auth's token as its file keeps it
// (MetadataAPIRefusedSince), across restarts, until a request works.
func APIRefusedSince(auth *Auth) (time.Time, bool) {
	if auth == nil || auth.Metadata == nil {
		return time.Time{}, false
	}
	text, _ := auth.Metadata[MetadataAPIRefusedSince].(string)
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(text))
	return at, err == nil
}

// devyreNoteAPIRefusalHeld notes, once a request's result is applied, whether the API's refusal
// it met holds the credential as a whole: what a refusal the router keeps meeting stays listed by
// through a refresh, which lifts the hold so the next try can be made (Manager.Update) but leaves
// the API refusing (the attack on round 4's fixes: each refresh flipped the row to signed in and
// woke the waiting sessions until the next 401). Only a request that works clears it.
func devyreNoteAPIRefusalHeld(auth *Auth, result Result) {
	if auth == nil || result.Success || !apiRefused(result.Error) || auth.devyreAPIRefused.count == 0 {
		return
	}
	auth.devyreAPIRefused.whole = auth.Unavailable && apiRefused(auth.LastError)
}

// apiRefused reports whether err is the API refusing an access token: a 401, never an invalid grant.
func apiRefused(err *Error) bool {
	return err != nil && !isInvalidGrantResultError(err) &&
		(err.StatusCode() == http.StatusUnauthorized || strings.EqualFold(strings.TrimSpace(err.Code), "unauthorized"))
}

// apiAnswer is what is listed and logged of an API's refusal: its message, safe for a log, at
// most maxAPIRefusalAnswer bytes, cut between characters.
func apiAnswer(err *Error) string {
	if err == nil {
		return ""
	}
	return tokenrefresh.Cut(logging.SafeDiagnosticForLog(err.Message), maxAPIRefusalAnswer)
}

// SignInListedStatusOf is how auth's sign-in stands as a supervising app is told it at now (the
// v8 listing's sign_in): SignInStatusOf, and one whose refreshes are fine but whose access token the
// provider's API refused (the whole credential: an API's 401 for one model while the others serve
// holds it for that model alone, and is not listed), where the router keeps its sign-in
// (keepsSignIn: it renews that token, or it is a long-lived one). Such a refusal is retrying
// (SignInReasonUnauthorized) while upstream holds the credential back until its next try, and
// refusing (SignInRefusing) once the API refused a just-refreshed token (a long-lived one: the
// same token) at apiRefusalsKept tries in a row, with since when, held or not, a refresh between
// included, until a request works: never ended.
func SignInListedStatusOf(auth *Auth, now time.Time) SignInStatus {
	status := signInStatusAt(auth, now)
	if status.State != SignInFine || auth == nil || !keepsSignIn(auth, now) {
		return status
	}
	refused := auth.LastError
	held := apiRefused(refused) && auth.Unavailable
	next := time.Time{}
	if held && auth.NextRetryAfter.After(now) {
		next = auth.NextRetryAfter
	}
	refusals := auth.devyreAPIRefused
	if refusals.count >= apiRefusalsKept && (held || refusals.whole) {
		return SignInStatus{State: SignInRefusing, Reason: SignInReasonUnauthorized, Answer: refusals.answer, Since: refusals.since, NextTryAt: next}
	}
	if !held || next.IsZero() {
		return status
	}
	return SignInStatus{State: SignInRetrying, Reason: SignInReasonUnauthorized, Answer: apiAnswer(refused), Since: refusals.since, NextTryAt: next}
}

// SignInListedStatusAcrossRestarts is SignInListedStatusOf as a supervising app is told it: where
// that says the sign-in is fine only because a restart forgot the refusals it counted, while the
// token file still keeps since when the API has refused its token (MetadataAPIRefusedSince: nothing
// has worked since), it is listed refusing since then, so the hours a supervising app counts before
// it offers a new sign-in go on across restarts (the attack's third round). Routing reads
// SignInListedStatusOf: the router tries such a credential as before, and its next request answers.
func SignInListedStatusAcrossRestarts(auth *Auth, now time.Time) SignInStatus {
	status := SignInListedStatusOf(auth, now)
	if status.State != SignInFine || !keepsSignIn(auth, now) {
		return status
	}
	if since, ok := APIRefusedSince(auth); ok {
		return SignInStatus{State: SignInRefusing, Reason: SignInReasonUnauthorized, Since: since}
	}
	return status
}

// devyreAPIRefusalHold reports whether auth is held for model only because the provider's API
// refused its access token, which the router tries again at the time it returns (refreshing it
// first; zero once that time passed, for one refusing): as the listing says it
// (SignInListedStatusOf), or for that model alone (for no model, a model lookup's: for any). Only
// for a credential whose sign-in the router keeps (keepsSignIn: its access token renewed, or a
// long-lived token; never an API key, nor a sign-in that ended).
func devyreAPIRefusalHold(auth *Auth, model string, now time.Time) (time.Time, bool) {
	// An API key's 401, or a token no sign-in keeps, is no passing refusal: nothing makes it a new one.
	if auth == nil || !keepsSignIn(auth, now) {
		return time.Time{}, false
	}
	if status := SignInListedStatusOf(auth, now); status.Reason == SignInReasonUnauthorized &&
		(status.State == SignInRetrying || status.State == SignInRefusing) {
		return status.NextTryAt, true
	}
	// For one model, its own hold; for none (a model lookup's), any model's.
	key := canonicalModelKey(model)
	first := time.Time{}
	for stateModel, state := range auth.ModelStates {
		if state == nil || (key != "" && canonicalModelKey(stateModel) != key) {
			continue
		}
		if apiRefused(state.LastError) && state.NextRetryAfter.After(now) {
			first = earlierTime(first, state.NextRetryAfter)
		}
	}
	return first, !first.IsZero()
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
	return SignInStatus{State: SignInEnded, Reason: reason, Cause: text("cause"), Answer: text("answer"), Since: since}, true
}

// noteSignInEndCause records what led to auth's ended sign-in, in what its token file keeps.
func noteSignInEndCause(auth *Auth, cause string) {
	if auth == nil || auth.Metadata == nil {
		return
	}
	ended, ok := auth.Metadata[MetadataSignInEnded].(map[string]any)
	if !ok {
		return
	}
	copied := make(map[string]any, len(ended)+1)
	for key, value := range ended {
		copied[key] = value
	}
	copied["cause"] = cause
	auth.Metadata[MetadataSignInEnded] = copied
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
	forgetRefreshRefusal(auth)
}

// clearSignInState forgets what failed refreshes said: the sign-in works again.
func clearSignInState(auth *Auth) {
	if auth == nil {
		return
	}
	delete(auth.Metadata, MetadataSignInEnded)
	auth.devyreSignIn = signInRetry{}
	forgetRefreshRefusal(auth)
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
// same tokens (a file the watcher read again, the router's own write of it, a config reload's API
// key): a passing failure, and a sign-in the provider refused for good, which the file alone does
// not say in full; and what its last replies said of its limits (its quota snapshot, which a
// replacement starts without: the watcher's first load, just after the port opens, dropped the
// headers of a start's first replies, and with them a long-lived account's only readings; round 5
// of Anvil's convenience audit, finding 1). New tokens (a new sign-in) are a new chance, and take
// none of it.
func devyreKeepSignInState(existing, replacement *Auth) {
	if existing == nil || replacement == nil {
		return
	}
	replacement.Quota = mergeQuotaObservation(replacement.Quota, existing.Quota)
	if !replacement.devyreSignIn.active() {
		replacement.devyreSignIn = existing.devyreSignIn
	}
	if replacement.devyreAPIRefused.count == 0 {
		replacement.devyreAPIRefused = existing.devyreAPIRefused
	}
	if replacement.devyreLongLived == (longLivedState{}) {
		replacement.devyreLongLived = existing.devyreLongLived
	}
	if !replacement.devyreHold.held() {
		replacement.devyreHold = existing.devyreHold
	}
	if replacement.devyreReadRefused == (readRefusal{}) {
		replacement.devyreReadRefused = existing.devyreReadRefused
	}
	if _, kept := ReadRenewedAt(replacement); !kept {
		if at, renewed := ReadRenewedAt(existing); renewed {
			setReadRenewedAt(replacement, at)
		}
	}
	if _, kept := RefreshRefusedOf(replacement); !kept {
		if refused, ok := existing.Metadata[MetadataRefreshRefused]; ok && replacement.Metadata != nil {
			replacement.Metadata[MetadataRefreshRefused] = refused
		}
	}
	if replacement.devyreReadAnswered == (readAnswered{}) {
		replacement.devyreReadAnswered = existing.devyreReadAnswered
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
