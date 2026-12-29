package auth

// devyre: a Claude account its provider refuses whatever it is asked, held whole. Two refusals are
// the account's own, never the request's nor the model's: its owner has not accepted Claude's updated
// terms, and its organization does not allow sign-ins like this one. Upstream reads each as the
// refusal of the one model asked: the account went on being listed as fine, every other model of it
// was tried and refused in turn, and one whose usage only its replies tell (an inference-only
// token's, devyre_long_lived.go) read as an account nobody had used yet, for three days
// (2026-12-26 to 29). So such a refusal holds every model of the credential, the listing says which
// it is and since when (`terms_held`, `organization_held`), and until a request on the account works
// the router asks again itself at each hold's end (devyre_account_hold_try.go), since a supervising
// app sends no turn to an account so listed.

import (
	"net/http"
	"strings"
	"time"
)

// accountRefusal is why a provider refuses an account whatever it is asked; empty for no refusal.
type accountRefusal string

const (
	// refusedForTerms: its owner has not accepted Claude's updated Consumer Terms.
	refusedForTerms accountRefusal = "terms"
	// refusedByOrganization: its organization allows no sign-in like this one, or is disabled.
	refusedByOrganization accountRefusal = "organization"
)

const (
	// termsHold is how long an inference-only token Claude refused for its updated terms is held
	// before the router asks again whether they were accepted. Nothing can ask such a token about
	// its account's terms (it reads no account settings), so a request is the question, one the
	// router sends itself once the hold ends: often enough that an account the person put right
	// comes back within minutes, seldom enough that the request it costs is no burden.
	termsHold = 10 * time.Minute
	// organizationHold is the same for an account its organization keeps out: someone else's
	// decision, mostly, which seldom changes within the hour. As long as any 403 holds a model.
	organizationHold = 30 * time.Minute
)

// holdFor is how long the refusal holds the account before the router asks again.
func (r accountRefusal) holdFor() time.Duration {
	if r == refusedForTerms {
		return termsHold
	}
	return organizationHold
}

// statusMessage is what a credential held for the refusal says of itself.
func (r accountRefusal) statusMessage() string {
	if r == refusedForTerms {
		return "terms not accepted"
	}
	return "organization not allowed"
}

// accountHold is what the router keeps in memory of a credential whose account its provider refuses:
// why, since when, when the router asks again, and the model the refusal came on. Its zero value is
// no hold.
type accountHold struct {
	refusal accountRefusal
	since   time.Time
	nextTry time.Time
	model   string
}

// held reports whether the account is held.
func (h accountHold) held() bool { return h.refusal != "" }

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

// ClaudeOrganizationRefusal reports whether status and message are Claude's refusal of an account
// for its organization, whatever the request: one that allows no OAuth sign-in ("OAuth
// authentication is currently not allowed for this organization.", `oauth_not_allowed_for_organization`)
// or one that is disabled ("This organization has been disabled.").
func ClaudeOrganizationRefusal(status int, message string) bool {
	if status != http.StatusBadRequest && status != http.StatusForbidden {
		return false
	}
	words := strings.ToLower(message)
	return strings.Contains(words, "oauth_not_allowed_for_organization") ||
		strings.Contains(words, "oauth authentication is currently not allowed for this organization") ||
		strings.Contains(words, "organization has been disabled")
}

// ClaudeAccountRefused reports whether status and message are Claude's refusal of auth's account,
// never of the request: another credential takes it. Its terms only for an inference-only token,
// long-lived or renewed (a supervising app asks any other sign-in about its terms itself, and the
// refusal stays the request's); its organization for every OAuth sign-in.
func ClaudeAccountRefused(auth *Auth, status int, message string) bool {
	return accountRefusalOf(auth, status, message) != ""
}

// accountRefusalOf is why status and message refuse auth's account; empty where they do not.
func accountRefusalOf(auth *Auth, status int, message string) accountRefusal {
	if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") || auth.AuthKind() == AuthKindAPIKey {
		return ""
	}
	switch {
	case InferenceOnly(auth) && ClaudeTermsRefusal(status, message):
		return refusedForTerms
	case ClaudeOrganizationRefusal(status, message):
		return refusedByOrganization
	default:
		return ""
	}
}

// TermsHeldSince is since when Claude has refused auth's account for its terms and the router holds
// it (the listing's `terms_held`), and when the router asks again whether they were accepted; zero
// times while it does not. It holds until a request on the account works, the router's own included
// (devyre_account_hold_try.go): listed past its next try only while that try is on its way.
func TermsHeldSince(auth *Auth) (since, until time.Time) {
	return heldSinceFor(auth, refusedForTerms)
}

// OrganizationHeldSince is the same for an account Claude refuses for its organization (the
// listing's `organization_held`).
func OrganizationHeldSince(auth *Auth) (since, until time.Time) {
	return heldSinceFor(auth, refusedByOrganization)
}

func heldSinceFor(auth *Auth, refusal accountRefusal) (since, until time.Time) {
	if auth == nil || auth.devyreHold.refusal != refusal {
		return time.Time{}, time.Time{}
	}
	return auth.devyreHold.since, auth.devyreHold.nextTry
}

// devyreHoldAccount applies what a request's result says of the credential's account once the
// result's own state is applied: a refusal of the account holds the whole credential (every model:
// the refusal is the account's), listed as such, and reports that it did, so the router asks again
// itself at the hold's end (devyre_account_hold_try.go); a request that worked lets go of it.
func devyreHoldAccount(auth *Auth, result Result, now time.Time) bool {
	if result.Success {
		devyreReleaseHold(auth, now)
		return false
	}
	if result.Error == nil || sentWithAnother(auth, result) {
		return false
	}
	refusal := accountRefusalOf(auth, result.Error.StatusCode(), result.Error.Message)
	if refusal == "" {
		return false
	}
	until := now.Add(refusal.holdFor())
	if auth.devyreHold.refusal != refusal {
		auth.devyreHold = accountHold{refusal: refusal, since: now, model: auth.devyreHold.model}
	}
	auth.devyreHold.nextTry = until
	if model := strings.TrimSpace(result.Model); model != "" {
		auth.devyreHold.model = model
	}
	held := cloneError(result.Error)
	auth.Unavailable = true
	auth.Status = StatusError
	auth.StatusMessage = refusal.statusMessage()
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

// devyreReleaseHold lets go of the account's hold once a request on the credential worked: the
// person accepted the terms, or the organization allows the sign-in.
func devyreReleaseHold(auth *Auth, now time.Time) {
	if !auth.devyreHold.held() {
		return
	}
	auth.devyreHold = accountHold{}
	refused := func(err *Error) bool {
		return err != nil && accountRefusalOf(auth, err.StatusCode(), err.Message) != ""
	}
	for _, state := range auth.ModelStates {
		if state != nil && refused(state.LastError) {
			resetModelState(state, now)
		}
	}
	if refused(auth.LastError) {
		auth.LastError = nil
		auth.StatusMessage = ""
		auth.NextRetryAfter = time.Time{}
	}
	updateAggregatedAvailability(auth, now)
	if !auth.Unavailable {
		auth.Status = StatusActive
	}
}
