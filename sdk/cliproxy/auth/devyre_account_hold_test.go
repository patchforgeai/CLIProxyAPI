package auth

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	internallogging "github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quotareading"
)

// organizationRefused is Claude's refusal of 2026-12-27, whole.
const organizationRefused = `{"type":"error","error":{"type":"permission_error","message":"OAuth authentication is currently not allowed for this organization.","details":{"error_code":"oauth_not_allowed_for_organization"}}}`

// devyreReplies has the router's own requests answered with the account's weekly limit at used, as a
// reply's headers say it, and names the models asked.
func devyreReplies(m *Manager, used float64, asked *[]string) {
	m.devyre.ask = func(ctx context.Context, _ *Auth, model string) error {
		*asked = append(*asked, model)
		internallogging.SetResponseHeaders(ctx, http.Header{
			"Anthropic-Ratelimit-Unified-7d-Utilization": {strconv.FormatFloat(used, 'f', -1, 64)},
			"Anthropic-Ratelimit-Unified-7d-Reset":       {strconv.FormatInt(time.Now().Add(49*time.Minute).Unix(), 10)},
			"Anthropic-Ratelimit-Unified-7d-Status":      {"allowed"},
		})
		return nil
	}
}

func devyreCooling(t *testing.T) {
	t.Helper()
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
}

// 2026-12-26 to 29: Claude refused every request of an account for its organization, one model at a
// time, and the listing said the account was fine: it read as one nobody had used yet. Its first
// refusal holds the whole account, the models never asked too, and is listed as such; the router asks again itself, and once the organization lets it in the account
// serves every model again, its reading with it.
func TestDevyreAnAccountRefusedForItsOrganizationIsHeldWholeAndSaysSo(t *testing.T) {
	devyreCooling(t)
	m, a := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "claude-opus-5-6", "claude-haiku-5-5")
	t.Cleanup(m.devyreStopHoldTries)
	t.Cleanup(func() { quotareading.Default().Forget(a.ID) })
	// Opus answered before, so it has a state of its own; Sonnet never was asked.
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: "claude-opus-5-6", Success: true})
	m.devyre.ask = func(context.Context, *Auth, string) error {
		return &Error{HTTPStatus: http.StatusForbidden, Message: organizationRefused}
	}
	m.MarkResult(context.Background(), Result{
		AuthID: a.ID, Provider: a.Provider, Model: "claude-haiku-5-5",
		Error:    &Error{HTTPStatus: http.StatusForbidden, Message: organizationRefused},
		SentWith: TokenDigest(authAccessToken(a)),
	})
	held, _ := m.GetByID(a.ID)
	since, next := OrganizationHeldSince(held)
	if since.IsZero() || next.Before(time.Now().Add(organizationHold-time.Minute)) {
		t.Fatalf("held since %v, next try %v; want held about %v", since, next, organizationHold)
	}
	if terms, _ := TermsHeldSince(held); !terms.IsZero() {
		t.Fatal("listed as waiting for its terms")
	}
	models := []string{"claude-opus-5-6", "claude-haiku-5-5", "claude-sonnet-5-6"}
	for _, model := range models {
		if blocked, _, _ := isAuthBlockedForModel(held, model, time.Now()); !blocked {
			t.Fatalf("%s goes on being sent to an account refused whatever it is asked", model)
		}
	}

	// Refused again at the hold's end: held on, since the first time.
	devyreHoldBack(m, a.ID)
	m.devyreTryHold(a.ID)
	again, _ := m.GetByID(a.ID)
	if since2, next2 := OrganizationHeldSince(again); !since2.Equal(since) || !next2.After(time.Now().Add(organizationHold-time.Minute)) {
		t.Fatalf("after the refusal again: held since %v (was %v), next try %v", since2, since, next2)
	}

	// Let in: every model serves at once, and the reply that said so is its reading.
	var asked []string
	devyreReplies(m, 0.25, &asked)
	devyreHoldBack(m, a.ID)
	m.devyreTryHold(a.ID)
	served, _ := m.GetByID(a.ID)
	if since3, _ := OrganizationHeldSince(served); !since3.IsZero() || served.Status != StatusActive {
		t.Fatalf("held since %v, status %v once a request worked", since3, served.Status)
	}
	for _, model := range models {
		if blocked, _, _ := isAuthBlockedForModel(served, model, time.Now()); blocked {
			t.Fatalf("%s is held still once the account serves", model)
		}
	}
	if served.Quota.Signals["Anthropic-Ratelimit-Unified-7d-Utilization"] != "0.25" {
		t.Fatalf("the reply that let it go left %v, want its limits", served.Quota.Signals)
	}
}

func TestDevyreWhichRefusalsAreTheAccounts(t *testing.T) {
	long := &Auth{Provider: "claude", Metadata: map[string]any{"access_token": "a", MetadataLongLived: true}}
	renews := &Auth{Provider: "claude", Metadata: map[string]any{"access_token": "a", "refresh_token": "r", "scope": "user:profile user:inference"}}
	codex := &Auth{Provider: "codex", Metadata: map[string]any{"access_token": "a", "refresh_token": "r"}}
	terms := termsRefusal{}.Error()
	disabled := `{"type":"error","error":{"type":"invalid_request_error","message":"This organization has been disabled."}}`
	cases := []struct {
		name    string
		auth    *Auth
		status  int
		message string
		want    accountRefusal
	}{
		{"its organization", long, 403, organizationRefused, refusedByOrganization},
		{"its organization, a sign-in that renews", renews, 403, organizationRefused, refusedByOrganization},
		{"its organization disabled", long, 400, disabled, refusedByOrganization},
		{"its terms", long, 400, terms, refusedForTerms},
		{"its terms, asked by the app itself", renews, 400, terms, ""},
		{"another provider's", codex, 403, organizationRefused, ""},
		{"a model it may not use", long, 403, `{"type":"error","error":{"type":"permission_error","message":"Your plan does not include this model."}}`, ""},
		{"an outage that quotes it", long, 503, organizationRefused, ""},
	}
	for _, c := range cases {
		if got := accountRefusalOf(c.auth, c.status, c.message); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
