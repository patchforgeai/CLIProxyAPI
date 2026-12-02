package auth

// devyre: a Claude credential made as Claude Code's long-lived token (devyre/README.md,
// "Long-lived Claude tokens"; internal/auth/claude/devyre_long_lived.go). It has no refresh
// token, ends at the end its answer gave (kept as the sign-in's end, MetadataSignInEndsAt), and
// is refused by the API in two ways: in passing, as any access token may be (read as the
// refreshed tokens' refusals are: SignInListedStatusOf), or for good, when the API says the token
// was revoked or has expired, which ends its sign-in (devyreLongLivedRefusal).

import (
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
)

const (
	// MetadataLongLived is the token file's key that marks a long-lived token: the one upstream's
	// Claude executor reads to look no profile up with such a token.
	MetadataLongLived = "setup_token"
	// MetadataRevocationToken is the token file's key for the refresh token a long-lived token's
	// answer gave, if any: never spent, kept to end the grant when its account is removed.
	MetadataRevocationToken = "revocation_token"
)

// LongLived reports whether auth is a long-lived token: a Claude OAuth credential marked as a setup
// token (SetupTokenMarked).
func LongLived(auth *Auth) bool {
	return auth != nil && strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") &&
		auth.AuthKind() != AuthKindAPIKey && SetupTokenMarked(auth)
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
	if result.Success || !LongLived(auth) || hasEndedSignIn(auth) {
		return false
	}
	kind, ended := devyreLongLivedRefusal(result.Error)
	if !ended {
		return false
	}
	markSignInEnded(auth, refreshOutcome{kind: kind, answer: apiAnswer(result.Error)}, now)
	auth.devyreAPIRefused = apiRefusals{}
	return true
}
