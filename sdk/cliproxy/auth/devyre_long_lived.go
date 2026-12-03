package auth

// devyre: a Claude credential made as Claude Code's long-lived token (devyre/README.md,
// "Long-lived Claude tokens"; internal/auth/claude/devyre_long_lived.go). It has no refresh
// token, ends at the end its answer gave (kept as the sign-in's end, MetadataSignInEndsAt), and
// is refused by the API in two ways: in passing, as any access token may be (read as the
// refreshed tokens' refusals are: SignInListedStatusOf), or for good, when the API says the token
// was revoked or has expired, which ends its sign-in (devyreLongLivedRefusal).

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	log "github.com/sirupsen/logrus"
)

const (
	// MetadataLongLived is the token file's key that marks a long-lived token: the one upstream's
	// Claude executor reads to look no profile up with such a token.
	MetadataLongLived = "setup_token"
	// MetadataRevocationToken is the token file's key for the refresh token a long-lived token's
	// answer gave, if any: never spent, kept to end the grant when its account is removed.
	MetadataRevocationToken = "revocation_token"
	// MetadataReplacedTokens is the token file's key for the long-lived tokens a new sign-in of the
	// account replaced and the router has yet to end, each with when it is due (the management
	// handler's devyre_long_lived.go): kept in the file, so a router stopped before then ends them at
	// its next start. A sign-in's own: never merged into the next one, which carries them itself.
	MetadataReplacedTokens = "replaced_tokens"
	// MetadataReplacedTokenLeft is when a replaced token's revocation could not be proved, so it
	// works until it is ended on claude.ai: listed for 30 days (`replaced_token_left`).
	MetadataReplacedTokenLeft = "replaced_token_left"
	// MetadataAPIRefusedSince is since when the provider's API has refused the credential's token,
	// kept in its file (devyre_sign_in.go, devyreNoteAPIRefusal) so a restart, which forgets the
	// refusals counted in memory, still lists it refused since then; cleared by a request that
	// works. A sign-in's own: never merged into the next one.
	MetadataAPIRefusedSince = "api_refused_since"
	// MetadataLongLivedRefused is why a sign-in that asked for a long-lived token went on as a
	// four-week one (internal/auth/claude LongLivedRefusal: when, Claude's status and words), listed
	// as `sign_in.long_lived_refused`. A sign-in's own: never merged into the next one, which asks
	// for a long-lived token again.
	MetadataLongLivedRefused = "long_lived_refused"
)

// LongLivedRefusedOf is why auth's sign-in, which asked for a long-lived token, went on as a
// four-week one, as its token file keeps it (MetadataLongLivedRefused): when, Claude's status and
// its words; false for any other sign-in.
func LongLivedRefusedOf(auth *Auth) (at time.Time, status int, answer string, ok bool) {
	if auth == nil || auth.Metadata == nil {
		return time.Time{}, 0, "", false
	}
	refused, isMap := auth.Metadata[MetadataLongLivedRefused].(map[string]any)
	if !isMap {
		return time.Time{}, 0, "", false
	}
	text, _ := refused["at"].(string)
	at, errParse := time.Parse(time.RFC3339, strings.TrimSpace(text))
	if errParse != nil {
		return time.Time{}, 0, "", false
	}
	switch value := refused["status"].(type) {
	case float64:
		status = int(value)
	case int:
		status = value
	}
	answer, _ = refused["answer"].(string)
	return at, status, strings.TrimSpace(answer), true
}

// InferenceOnly reports whether auth is a Claude OAuth credential whose token reaches inference
// alone (SetupTokenMarked): Claude Code reads the usage page and the profile only with
// `user:profile`, so nothing asks them of it.
func InferenceOnly(auth *Auth) bool {
	return auth != nil && strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") &&
		auth.AuthKind() != AuthKindAPIKey && SetupTokenMarked(auth)
}

// LongLived reports whether auth is a long-lived token: an inference-only credential with nothing
// to refresh it. One whose answer came with a refresh token and a short life is an ordinary
// sign-in the router renews, inference-only all the same (the attack's finding 3).
func LongLived(auth *Auth) bool {
	return InferenceOnly(auth) && !authHasRefreshCredential(auth)
}

// SetupTokenMarked reports whether auth's token file or attributes mark it a setup token
// (MetadataLongLived, or upstream's other marks), or its granted scope reaches neither the profile
// nor the office: upstream's executor's one reading of it, which looks no profile up with one.
func SetupTokenMarked(auth *Auth) bool {
	if auth == nil {
		return false
	}
	for _, key := range []string{MetadataLongLived, "is_setup_token"} {
		if marked, _ := auth.Metadata[key].(bool); marked {
			return true
		}
	}
	if kind := strings.ToLower(auth.Attributes["auth_kind"]); kind == "setup_token" || kind == "setup-token" {
		return true
	}
	scopes := strings.ToLower(authMetadataString(auth, "scopes"))
	if scopes == "" {
		scopes = strings.ToLower(authMetadataString(auth, "scope"))
	}
	return scopes != "" && !strings.Contains(scopes, "user:profile") && !strings.Contains(scopes, "user:office")
}

// keepsSignIn reports whether the router keeps auth's sign-in, so that an API's refusal of its
// token is a passing one (SignInListedStatusOf, devyreAPIRefusalHold): one whose access token it
// renews (RenewsAccessToken), or a long-lived token whose sign-in has not ended.
func keepsSignIn(auth *Auth, now time.Time) bool {
	if RenewsAccessToken(auth) {
		return true
	}
	return LongLived(auth) && signInStatusAt(auth, now).State != SignInEnded
}

// longLivedEnd is the end of a long-lived token's sign-in at now: past the end its answer gave,
// it is ended at its time limit, its token with it (nothing serves it after).
func longLivedEnd(auth *Auth, now time.Time) (SignInStatus, bool) {
	if !LongLived(auth) {
		return SignInStatus{}, false
	}
	ends, ok := SignInEndsAt(auth)
	if !ok || now.Before(ends) {
		return SignInStatus{}, false
	}
	return SignInStatus{State: SignInEnded, Reason: tokenrefresh.KindEnded, Since: ends}, true
}

// longLivedRefusals are the API's words for a token refused for good, each with the kind of end
// it is, as Claude Code classes them (its server-denial reasons, read in its 2.1.296 bundle):
// "OAuth token has been revoked" (a 403 with it is its revoked token too), "OAuth access token has
// been revoked", "OAuth token has expired", an organization's or workspace's access revoked, and
// the OAuth application deactivated. Anything else, "OAuth access token is invalid" included, is a
// refusal in passing: only an answer that the token ended or was revoked ends it.
var longLivedRefusals = []struct {
	words string
	kind  tokenrefresh.Kind
}{
	{"oauth token has been revoked", tokenrefresh.KindRevoked},
	{"oauth access token has been revoked", tokenrefresh.KindRevoked},
	{"organization access has been revoked", tokenrefresh.KindRevoked},
	{"workspace access has been revoked", tokenrefresh.KindRevoked},
	{"oauth token application has been deactivated", tokenrefresh.KindRevoked},
	{"oauth token has expired", tokenrefresh.KindEnded},
	{"oauth access token has expired", tokenrefresh.KindEnded},
}

// devyreLongLivedRefusal reports whether err is the API refusing a long-lived token for good
// (longLivedRefusals: a 401, or a 403, that says so), and as what kind of end.
func devyreLongLivedRefusal(err *Error) (tokenrefresh.Kind, bool) {
	if err == nil || isInvalidGrantResultError(err) {
		return "", false
	}
	status := err.StatusCode()
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return "", false
	}
	message := strings.ToLower(err.Message)
	for _, refusal := range longLivedRefusals {
		if strings.Contains(message, refusal.words) {
			return refusal.kind, true
		}
	}
	return "", false
}

// devyreEndLongLivedSignIn ends a long-lived token's sign-in the API refused for good, which its
// token file keeps (MetadataSignInEnded): never tried as a passing refusal again until its tokens
// change. It reports whether it did.
func devyreEndLongLivedSignIn(auth *Auth, result Result, now time.Time) bool {
	// An answer that does not say which token its request carried (SentWith empty: a path that
	// keeps no note of it) may be about a token a new sign-in replaced: it ends nothing, and reads
	// as a refusal in passing (the attack's second round, its first nit).
	if result.Success || result.SentWith == "" || !LongLived(auth) || hasEndedSignIn(auth) || sentWithAnother(auth, result) {
		return false
	}
	kind, ended := devyreLongLivedRefusal(result.Error)
	if !ended {
		return false
	}
	before := SignInListedStatusOf(auth, now)
	markSignInEnded(auth, refreshOutcome{kind: kind, answer: apiAnswer(result.Error)}, now)
	auth.devyreAPIRefused = apiRefusals{}
	// Said where it ends, with its step and the API's answer, as a refresh's end is said (round 5
	// of Anvil's convenience audit, finding 4: this end left no line why).
	logSignInChange(auth, "request", before, SignInStatusOf(auth))
	return true
}

// TokenDigest is how an executor names the access token a request carried (Error.SentWith): the
// same digest the router keeps of a refused token, never the token.
func TokenDigest(token string) string {
	return tokenDigest(token)
}

// sentWithAnother reports whether result answered a request sent with another access token than
// the one auth holds now: one a renewal or a new sign-in replaced while the request was in flight,
// whose answer (revoked, refused) says nothing of the token the credential holds. Never for an API
// key, nor a credential that holds no access token: nothing replaces theirs.
func sentWithAnother(auth *Auth, result Result) bool {
	if result.SentWith == "" || auth == nil || auth.AuthKind() == AuthKindAPIKey {
		return false
	}
	current := authAccessToken(auth)
	return current != "" && result.SentWith != tokenDigest(current)
}

// longLivedState is what the router keeps in memory of an inference-only token beyond its sign-in:
// since when Claude has refused its account for terms its owner has not accepted (zero while not),
// when the router asks again whether they were (devyre_terms_try.go), with the model the refusal
// came on, and whether its first reply was logged.
type longLivedState struct {
	termsSince    time.Time
	termsNextTry  time.Time
	termsModel    string
	headersLogged bool
	// worked is when a request on it last worked: a terms refusal another computer found before it
	// holds nothing here (devyre_carry.go DevyreHoldTermsFrom).
	worked time.Time
}

// termsHold is how long an inference-only token Claude refused for its updated terms is held
// before the router asks again whether they were accepted. Nothing can ask such a token about its
// account's terms (it reads no account settings), so a request is the question, one the router
// sends itself once the hold ends (devyre_terms_try.go): often enough that an account the person
// put right comes back within minutes, seldom enough that the request it costs is no burden.
const termsHold = 10 * time.Minute

// ClaudeTermsRefusal reports whether status and message are Claude's refusal of an account until
// its owner accepts the updated Consumer Terms (a 400 or 403, in the words Anvil reads it by).
func ClaudeTermsRefusal(status int, message string) bool {
	if status != http.StatusBadRequest && status != http.StatusForbidden {
		return false
	}
	words := strings.ToLower(message)
	return strings.Contains(words, "updated our consumer terms") ||
		strings.Contains(words, "accept them in claude.ai") ||
		strings.Contains(words, "accept the updated terms") ||
		strings.Contains(words, "accept the updated consumer terms")
}

// devyreAccountRefusal reports whether err is a refusal of the account that made the request, never
// the request's own fault (an executor's DevyreAccountRefusal): another credential takes it.
func devyreAccountRefusal(err error) bool {
	type accountRefusal interface{ DevyreAccountRefusal() bool }
	var refused accountRefusal
	return errors.As(err, &refused) && refused != nil && refused.DevyreAccountRefusal()
}

// TermsHeldSince is since when Claude has refused auth's account for its terms and the router holds
// it (the listing's `terms_held`), and when the router asks again whether they were accepted; zero
// times while it does not. It holds until a request on the account works, the router's own included
// (devyre_terms_try.go): listed past its next try only while that try is on its way.
func TermsHeldSince(auth *Auth) (since, until time.Time) {
	if auth == nil || auth.devyreLongLived.termsSince.IsZero() {
		return time.Time{}, time.Time{}
	}
	return auth.devyreLongLived.termsSince, auth.devyreLongLived.termsNextTry
}

// devyreResultForCredential is a request's result as it bears on the credential: a refusal of a
// token the credential no longer holds (a renewal replaced it while the request was in flight)
// holds nothing of it, as a request's own fault would not.
func devyreResultForCredential(auth *Auth, result Result) Result {
	if result.Success || result.Error == nil || !sentWithAnother(auth, result) {
		return result
	}
	status := result.Error.StatusCode()
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return result
	}
	spared := cloneError(result.Error)
	spared.Code = requestScopedErrorCode
	result.Error = spared
	return result
}

// devyreAfterResult applies what a request's result says of an inference-only token's account once
// the result's own state is applied: Claude's terms refusal holds the whole credential for termsHold
// (every model: the terms are the account's), listed as such, and reports that it did, so the
// router asks again itself at the hold's end (devyre_terms_try.go); a request that worked lets go
// of it. And its first reply in this run is logged with whether it carried the rate-limit headers
// its readings come from. Inference-only decides, not long-lived: a sign-in of that scope the
// router renews (a capped life, the attack's finding 3) has no other way to ask about its terms
// either (the second round's minor 3).
func devyreAfterResult(auth *Auth, result Result, headers http.Header, now time.Time) bool {
	if !InferenceOnly(auth) {
		return false
	}
	if result.Success {
		auth.devyreLongLived.worked = now
		if !auth.devyreLongLived.headersLogged {
			auth.devyreLongLived.headersLogged = true
			came := false
			for name := range headers {
				if strings.HasPrefix(strings.ToLower(name), "anthropic-ratelimit-unified-") {
					came = true
					break
				}
			}
			logLongLivedReply(auth, came)
		}
		devyreReleaseTermsHold(auth, now)
		return false
	}
	if result.Error == nil || sentWithAnother(auth, result) || !ClaudeTermsRefusal(result.Error.StatusCode(), result.Error.Message) {
		return false
	}
	until := now.Add(termsHold)
	if auth.devyreLongLived.termsSince.IsZero() {
		auth.devyreLongLived.termsSince = now
	}
	auth.devyreLongLived.termsNextTry = until
	if model := strings.TrimSpace(result.Model); model != "" {
		auth.devyreLongLived.termsModel = model
	}
	held := cloneError(result.Error)
	auth.Unavailable = true
	auth.Status = StatusError
	auth.StatusMessage = "terms not accepted"
	auth.LastError = held
	if until.After(auth.NextRetryAfter) {
		auth.NextRetryAfter = until
	}
	for _, state := range auth.ModelStates {
		if state == nil {
			continue
		}
		state.Unavailable = true
		state.Status = StatusError
		state.LastError = cloneError(held)
		if until.After(state.NextRetryAfter) {
			state.NextRetryAfter = until
		}
	}
	return true
}

// devyreReleaseTermsHold lets go of a terms hold once a request on the credential worked: the
// person accepted the terms.
func devyreReleaseTermsHold(auth *Auth, now time.Time) {
	if auth.devyreLongLived.termsSince.IsZero() {
		return
	}
	auth.devyreLongLived.termsSince = time.Time{}
	auth.devyreLongLived.termsNextTry = time.Time{}
	termsHeld := func(err *Error) bool { return err != nil && ClaudeTermsRefusal(err.StatusCode(), err.Message) }
	for _, state := range auth.ModelStates {
		if state != nil && termsHeld(state.LastError) {
			resetModelState(state, now)
		}
	}
	if termsHeld(auth.LastError) {
		auth.LastError = nil
		auth.StatusMessage = ""
		auth.NextRetryAfter = time.Time{}
	}
	updateAggregatedAvailability(auth, now)
	if !auth.Unavailable {
		auth.Status = StatusActive
	}
}

// logLongLivedReply says whether a long-lived token's first reply in this run carried the
// rate-limit headers its readings come from: the first real one tells whether its usage can show.
func logLongLivedReply(auth *Auth, headers bool) {
	log.WithFields(signInLogFields(auth)).WithField("headers", headers).
		Infof("%s: a long-lived token's first reply here; its rate-limit headers came: %t", signInName(auth), headers)
}
