package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// The credentials a refusal is decided over, as 2026-11-24 had them on one computer: one signed
// out (a 401, no refresh to come), one turned off, and one held for the model's own weekly limit
// until next.
func devyreRefusalCandidates(model string, next time.Time) (signedOut, disabled, held *Auth) {
	signedOut = &Auth{
		ID:            "devyre-refusal-signed-out",
		Provider:      "claude",
		Status:        StatusError,
		Unavailable:   true,
		StatusMessage: "unauthorized",
		LastError:     &Error{Code: "unauthorized", Message: "unauthorized", HTTPStatus: http.StatusUnauthorized},
	}
	disabled = &Auth{ID: "devyre-refusal-disabled", Provider: "claude", Disabled: true, Status: StatusDisabled}
	held = &Auth{
		ID:       "devyre-refusal-held",
		Provider: "claude",
		Status:   StatusActive,
		ModelStates: map[string]*ModelState{
			model: {
				Status:         StatusError,
				Unavailable:    true,
				NextRetryAfter: next,
				Quota:          QuotaState{Exceeded: true, Reason: "quota", NextRecoverAt: next},
				LastError:      &Error{Code: "rate_limit_error", Message: "rate limited", HTTPStatus: http.StatusTooManyRequests},
			},
		},
	}
	return signedOut, disabled, held
}

// Credentials signed out while in use: one whose 401 led to a refresh its provider refused for good
// (the sign-in ended, its token file says so), and one whose model's request met an invalid grant,
// each held 30 minutes by MarkResult. They serve nothing until signed in again. (A 401 whose
// refreshes are fine is reconnecting instead: devyreRefusalAPIRefused.)
func devyreRefusalRevoked(model string, retry time.Time) (unauthorized, invalidGrant *Auth) {
	unauthorized = &Auth{
		ID:             "devyre-refusal-revoked",
		Provider:       "claude",
		Status:         StatusError,
		StatusMessage:  "sign-in ended by the provider (revoked)",
		Unavailable:    true,
		NextRetryAfter: retry,
		Metadata: map[string]any{
			MetadataSignInEnded: map[string]any{"reason": "revoked", "answer": "invalid_grant", "at": "2026-11-28T09:00:00Z"},
		},
		LastError: &Error{Code: "unauthorized", Message: "invalid x-api-key", HTTPStatus: http.StatusUnauthorized},
		ModelStates: map[string]*ModelState{
			model: {
				Status:         StatusError,
				Unavailable:    true,
				NextRetryAfter: retry,
				LastError:      &Error{Message: "invalid x-api-key", HTTPStatus: http.StatusUnauthorized},
			},
		},
	}
	invalidGrant = &Auth{
		ID:       "devyre-refusal-invalid-grant",
		Provider: "claude",
		Status:   StatusActive,
		ModelStates: map[string]*ModelState{
			model: {
				Status:         StatusError,
				Unavailable:    true,
				NextRetryAfter: retry,
				LastError:      &Error{Code: "invalid_grant", Message: "invalid_grant: refresh token revoked", HTTPStatus: http.StatusBadRequest},
			},
		},
	}
	return unauthorized, invalidGrant
}

// A credential whose last request failed for a moment and that is tried again at next.
func devyreRefusalTransient(model string, next time.Time) *Auth {
	return &Auth{
		ID:       "devyre-refusal-transient",
		Provider: "claude",
		Status:   StatusActive,
		ModelStates: map[string]*ModelState{
			model: {
				Status:         StatusError,
				Unavailable:    true,
				NextRetryAfter: next,
				LastError:      &Error{Code: "server_error", Message: "overloaded", HTTPStatus: http.StatusServiceUnavailable},
			},
		},
	}
}

// devyreWantLimit checks that err is the model cooldown, ending when the held credential's hold
// ends as seen from before, a time taken before the refusal was asked for.
func devyreWantLimit(t *testing.T, err error, until, before time.Time) {
	t.Helper()
	var cooldown *modelCooldownError
	if !errors.As(err, &cooldown) {
		t.Fatalf("refusal = %T (%v), want the model cooldown", err, err)
	}
	if cooldown.StatusCode() != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", cooldown.StatusCode())
	}
	if want := until.Sub(before); cooldown.resetIn > want || cooldown.resetIn < want-time.Minute {
		t.Fatalf("reset in %s, want the held credential's %s", cooldown.resetIn, want)
	}
}

func devyreWantUnavailable(t *testing.T, err error) {
	t.Helper()
	var cooldown *modelCooldownError
	if errors.As(err, &cooldown) {
		t.Fatalf("refusal = the model cooldown, want 503 no auth available")
	}
	var unavailable *authUnavailableError
	if !errors.As(err, &unavailable) {
		t.Fatalf("refusal = %T (%v), want no auth available", err, err)
	}
	if status := unavailable.base.HTTPStatus; status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", status)
	}
}

func TestDevyreLimitRefusal_SelectionBesideSignedOutAndDisabledIsTheLimit(t *testing.T) {
	t.Parallel()
	const model = "claude-fable-5-2"
	next := time.Now().Add(23 * time.Minute)
	signedOut, disabled, held := devyreRefusalCandidates(model, next)

	manager := NewManager(nil, nil, nil)
	before := time.Now()
	_, err := manager.availableAuthsForRouteModel([]*Auth{signedOut, held, disabled}, "claude", model, time.Now())
	devyreWantLimit(t, err, next, before)
}

func TestDevyreLimitRefusal_SelectionBesideATransientFailureStaysUnavailable(t *testing.T) {
	t.Parallel()
	const model = "claude-fable-5-2"
	next := time.Now().Add(23 * time.Minute)
	signedOut, _, held := devyreRefusalCandidates(model, next)
	transient := devyreRefusalTransient(model, time.Now().Add(30*time.Second))

	manager := NewManager(nil, nil, nil)
	_, err := manager.availableAuthsForRouteModel([]*Auth{signedOut, held, transient}, "claude", model, time.Now())
	devyreWantUnavailable(t, err)
}

func TestDevyreLimitRefusal_SelectionWithEveryCredentialSignedOutStaysTerminal(t *testing.T) {
	t.Parallel()
	const model = "claude-fable-5-2"
	signedOut, _, _ := devyreRefusalCandidates(model, time.Now().Add(time.Hour))

	manager := NewManager(nil, nil, nil)
	_, err := manager.availableAuthsForRouteModel([]*Auth{signedOut}, "claude", model, time.Now())
	var cooldown *modelCooldownError
	if errors.As(err, &cooldown) {
		t.Fatal("refusal = the model cooldown, want the terminal no auth available")
	}
	if !IsTerminalAuthError(err) {
		t.Fatalf("refusal = %T (%v), want a terminal auth error", err, err)
	}
}

func TestDevyreLimitRefusal_SchedulerBesideSignedOutIsTheLimit(t *testing.T) {
	const model = "devyre-limit-refusal-single"
	next := time.Now().Add(23 * time.Minute)
	signedOut, _, held := devyreRefusalCandidates(model, next)
	registerSchedulerModels(t, "claude", model, signedOut.ID, held.ID)

	scheduler := newSchedulerForTest(&RoundRobinSelector{}, signedOut, held)
	before := time.Now()
	_, err := scheduler.pickSingle(context.Background(), "claude", model, cliproxyexecutor.Options{}, nil)
	devyreWantLimit(t, err, next, before)
}

func TestDevyreLimitRefusal_SchedulerBesideATransientFailureStaysUnavailable(t *testing.T) {
	const model = "devyre-limit-refusal-single-transient"
	next := time.Now().Add(23 * time.Minute)
	signedOut, _, held := devyreRefusalCandidates(model, next)
	transient := devyreRefusalTransient(model, time.Now().Add(30*time.Second))
	registerSchedulerModels(t, "claude", model, signedOut.ID, held.ID, transient.ID)

	scheduler := newSchedulerForTest(&RoundRobinSelector{}, signedOut, held, transient)
	_, err := scheduler.pickSingle(context.Background(), "claude", model, cliproxyexecutor.Options{}, nil)
	devyreWantUnavailable(t, err)
}

func TestDevyreLimitRefusal_MixedSchedulerBesideSignedOutIsTheLimit(t *testing.T) {
	const model = "devyre-limit-refusal-mixed"
	next := time.Now().Add(23 * time.Minute)
	signedOut, _, held := devyreRefusalCandidates(model, next)
	registerSchedulerModels(t, "claude", model, signedOut.ID, held.ID)

	scheduler := newSchedulerForTest(&RoundRobinSelector{}, signedOut, held)
	before := time.Now()
	_, _, err := scheduler.pickMixed(context.Background(), []string{"claude"}, model, cliproxyexecutor.Options{}, nil)
	devyreWantLimit(t, err, next, before)
}

func TestDevyreLimitRefusal_SignedOutWhileInUseIsOutBesideALimit(t *testing.T) {
	const model = "devyre-limit-refusal-revoked"
	next := time.Now().Add(23 * time.Minute)
	retry := time.Now().Add(5 * time.Minute)
	_, _, held := devyreRefusalCandidates(model, next)
	unauthorized, invalidGrant := devyreRefusalRevoked(model, retry)
	registerSchedulerModels(t, "claude", model, held.ID, unauthorized.ID, invalidGrant.ID)
	auths := []*Auth{unauthorized, held, invalidGrant}

	// Through each way of picking, the limit, ending as its hold does: never at the signed-out
	// credentials' next try, which only meets the same refusal.
	manager := NewManager(nil, nil, nil)
	before := time.Now()
	_, err := manager.availableAuthsForRouteModel(auths, "claude", model, time.Now())
	devyreWantLimit(t, err, next, before)

	scheduler := newSchedulerForTest(&RoundRobinSelector{}, auths...)
	before = time.Now()
	_, err = scheduler.pickSingle(context.Background(), "claude", model, cliproxyexecutor.Options{}, nil)
	devyreWantLimit(t, err, next, before)
	before = time.Now()
	_, _, err = scheduler.pickMixed(context.Background(), []string{"claude"}, model, cliproxyexecutor.Options{}, nil)
	devyreWantLimit(t, err, next, before)
}

func TestDevyreLimitRefusal_SignedOutWhileInUseAloneIsNoLimit(t *testing.T) {
	const model = "devyre-limit-refusal-revoked-alone"
	retry := time.Now().Add(5 * time.Minute)
	unauthorized, invalidGrant := devyreRefusalRevoked(model, retry)
	registerSchedulerModels(t, "claude", model, unauthorized.ID, invalidGrant.ID)
	manager := NewManager(nil, nil, nil)
	_, err := manager.availableAuthsForRouteModel([]*Auth{unauthorized, invalidGrant}, "claude", model, time.Now())
	var cooldown *modelCooldownError
	if errors.As(err, &cooldown) {
		t.Fatalf("refusal = the model cooldown with no credential at a limit, want no auth available")
	}
}

func TestDevyreLimitOverSignIn(t *testing.T) {
	const model = "devyre-limit-over-sign-in"
	next := time.Now().Add(23 * time.Minute)
	_, _, held := devyreRefusalCandidates(model, next)
	unauthorized, _ := devyreRefusalRevoked(model, time.Now().Add(5*time.Minute))
	manager := NewManager(nil, nil, nil)
	manager.auths[held.ID] = held
	manager.auths[unauthorized.ID] = unauthorized
	signInRefused := &Error{Message: "invalid x-api-key", HTTPStatus: http.StatusUnauthorized}
	limitRefused := &Error{Message: "rate limited", HTTPStatus: http.StatusTooManyRequests}
	cooling := newModelCooldownError(model, "", time.Minute)
	noneLeft := &Error{Code: "auth_not_found", Message: "no auth candidates"}
	bothTried := map[string]struct{}{held.ID: {}, unauthorized.ID: {}}
	signedOutTried := map[string]struct{}{unauthorized.ID: {}}

	// The signed-out account's try came up, the rest are held: the router's own refusal.
	if got := manager.devyreLimitOverSignIn(false, signInRefused, cooling, signedOutTried, model); got != cooling {
		t.Fatalf("with the rest held = %v, want the router's model cooldown", got)
	}
	// Every account tried, the signed-out one last: the limit, from the accounts as they are held.
	before := time.Now()
	devyreWantLimit(t, manager.devyreLimitOverSignIn(false, signInRefused, noneLeft, bothTried, model), next, before)
	// The limit's own refusal last, carrying the provider's reset, stands.
	if got := manager.devyreLimitOverSignIn(false, limitRefused, noneLeft, bothTried, model); got != nil {
		t.Fatalf("with a limit's refusal last = %v, want it to stand", got)
	}
	// Signed out alone is no limit; Home's rounds time their own retries.
	if got := manager.devyreLimitOverSignIn(false, signInRefused, noneLeft, signedOutTried, model); got != nil {
		t.Fatalf("with only a signed-out account = %v, want the refusal to stand", got)
	}
	if got := manager.devyreLimitOverSignIn(true, signInRefused, cooling, signedOutTried, model); got != nil {
		t.Fatalf("in Home's rounds = %v, want nothing", got)
	}
}

// A credential whose access token ran out and whose refresh failed in passing: the router tries
// it again at next (a zero next: its refresh is due now).
func devyreRefusalReconnecting(id string, next time.Time) *Auth {
	return &Auth{
		ID:       id,
		Provider: "claude",
		Status:   StatusError,
		Metadata: map[string]any{
			"access_token":  "devyre-test-access",
			"refresh_token": "devyre-test-refresh",
			"expired":       time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339),
		},
		Unavailable:      true,
		NextRefreshAfter: next,
		devyreSignIn:     signInRetry{reason: "unreachable", since: time.Now().Add(-10 * time.Minute), failures: 3},
	}
}

// devyreWantReconnecting checks that err is the reconnecting refusal, back within about `in`.
func devyreWantReconnecting(t *testing.T, err error, in time.Duration) {
	t.Helper()
	var reconnecting *accountsReconnectingError
	if !errors.As(err, &reconnecting) {
		t.Fatalf("refusal = %T (%v), want accounts_reconnecting", err, err)
	}
	if reconnecting.StatusCode() != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", reconnecting.StatusCode())
	}
	if reconnecting.retryIn > in || reconnecting.retryIn < in-time.Minute {
		t.Fatalf("back in %s, want about %s", reconnecting.retryIn, in)
	}
	headers := reconnecting.Headers()
	if headers.Get("Retry-After") == "" || headers.Get("Content-Type") != "application/json" {
		t.Fatalf("headers = %v, want Retry-After and JSON", headers)
	}
	if !strings.Contains(err.Error(), `"code":"accounts_reconnecting"`) {
		t.Fatalf("body = %s, want its code", err.Error())
	}
}

// Every account out of a token, its refresh to come, beside one signed out and one turned off:
// the passing refusal, back at the first try, through each way of picking.
func TestDevyreReconnectingRefusal_EveryAccountOutOfATokenIsReconnecting(t *testing.T) {
	const model = "devyre-reconnecting-refusal"
	signedOut, disabled, _ := devyreRefusalCandidates(model, time.Now().Add(time.Hour))
	soon := devyreRefusalReconnecting("devyre-reconnecting-soon", time.Now().Add(40*time.Second))
	later := devyreRefusalReconnecting("devyre-reconnecting-later", time.Now().Add(3*time.Minute))
	auths := []*Auth{signedOut, soon, disabled, later}
	registerSchedulerModels(t, "claude", model, signedOut.ID, soon.ID, disabled.ID, later.ID)

	manager := NewManager(nil, nil, nil)
	_, err := manager.availableAuthsForRouteModel(auths, "claude", model, time.Now())
	devyreWantReconnecting(t, err, 40*time.Second)

	scheduler := newSchedulerForTest(&RoundRobinSelector{}, auths...)
	_, err = scheduler.pickSingle(context.Background(), "claude", model, cliproxyexecutor.Options{}, nil)
	devyreWantReconnecting(t, err, 40*time.Second)
	_, _, err = scheduler.pickMixed(context.Background(), []string{"claude"}, model, cliproxyexecutor.Options{}, nil)
	devyreWantReconnecting(t, err, 40*time.Second)
}

// Beside an account held for a limit that ends sooner than the first try, back at its end; one
// due now is tried within seconds.
func TestDevyreReconnectingRefusal_BackAtTheFirstTryOrHoldsEnd(t *testing.T) {
	const model = "devyre-reconnecting-refusal-held"
	_, _, held := devyreRefusalCandidates(model, time.Now().Add(20*time.Second))
	reconnecting := devyreRefusalReconnecting("devyre-reconnecting-held", time.Now().Add(5*time.Minute))
	manager := NewManager(nil, nil, nil)
	_, err := manager.availableAuthsForRouteModel([]*Auth{held, reconnecting}, "claude", model, time.Now())
	devyreWantReconnecting(t, err, 20*time.Second)

	due := devyreRefusalReconnecting("devyre-reconnecting-due", time.Time{})
	_, err = manager.availableAuthsForRouteModel([]*Auth{due}, "claude", model, time.Now())
	devyreWantReconnecting(t, err, reconnectingTryFloor)
}

// One that comes back by itself for another reason leaves upstream's refusal, as beside a limit;
// one whose sign-in ended is out, not reconnecting.
func TestDevyreReconnectingRefusal_NotBesideATransientFailureNorForAnEndedSignIn(t *testing.T) {
	const model = "devyre-reconnecting-refusal-transient"
	reconnecting := devyreRefusalReconnecting("devyre-reconnecting-transient", time.Now().Add(time.Minute))
	transient := devyreRefusalTransient(model, time.Now().Add(30*time.Second))
	manager := NewManager(nil, nil, nil)
	_, err := manager.availableAuthsForRouteModel([]*Auth{reconnecting, transient}, "claude", model, time.Now())
	devyreWantUnavailable(t, err)

	ended := devyreRefusalReconnecting("devyre-reconnecting-ended", time.Now().Add(time.Minute))
	ended.Metadata[MetadataSignInEnded] = map[string]any{"reason": "ended", "answer": "Refresh token expired", "at": "2026-11-28T09:00:00Z"}
	if _, ok := devyreReconnecting(ended, time.Now()); ok {
		t.Fatal("a sign-in its provider ended reads as reconnecting")
	}
}

// A request whose last try met a refused sign-in while every other account is reconnecting ends
// reconnecting, not as the refused sign-in.
func TestDevyreLimitOverSignInBesideReconnecting(t *testing.T) {
	const model = "devyre-limit-over-sign-in-reconnecting"
	unauthorized, _ := devyreRefusalRevoked(model, time.Now().Add(5*time.Minute))
	reconnecting := devyreRefusalReconnecting("devyre-over-sign-in-reconnecting", time.Now().Add(time.Minute))
	manager := NewManager(nil, nil, nil)
	manager.auths[unauthorized.ID] = unauthorized
	manager.auths[reconnecting.ID] = reconnecting
	signInRefused := &Error{Message: "invalid x-api-key", HTTPStatus: http.StatusUnauthorized}
	noneLeft := &Error{Code: "auth_not_found", Message: "no auth candidates"}
	tried := map[string]struct{}{unauthorized.ID: {}, reconnecting.ID: {}}
	devyreWantReconnecting(t, manager.devyreLimitOverSignIn(false, signInRefused, noneLeft, tried, model), time.Minute)
}

// A credential whose access token the provider's API refused (a 401) while its refreshes are fine,
// as MarkResult holds it: the whole of it, and the model, until retry.
func devyreRefusalAPIRefused(model string, retry time.Time) *Auth {
	return &Auth{
		ID:             "devyre-refusal-api-refused",
		Provider:       "claude",
		Status:         StatusError,
		StatusMessage:  "unauthorized",
		Unavailable:    true,
		NextRetryAfter: retry,
		Metadata:       map[string]any{"access_token": "devyre-test-access", "refresh_token": "devyre-test-refresh"},
		LastError:      &Error{Code: "unauthorized", Message: "authentication_error", HTTPStatus: http.StatusUnauthorized},
		ModelStates: map[string]*ModelState{
			model: {
				Status:         StatusError,
				Unavailable:    true,
				NextRetryAfter: retry,
				LastError:      &Error{Message: "authentication_error", HTTPStatus: http.StatusUnauthorized},
			},
		},
	}
}

// The attack on round 4 of Anvil's convenience audit (major 2): an incident's 401 on every account,
// the refreshes fine. The listing said retrying, the router's own refusals signed out: the turn
// that met the 401 ended as a refused sign-in, the next ones within the 30 minutes as a server
// error, and a model lookup's 401 counted as no models. Now each reads it as reconnecting.
func TestDevyreAnAPIRefusalIsReconnectingInTheRoutersOwnDecisions(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })

	const model = "model-a"
	m, a := devyreRenewedManager(t, model)
	refusal := &Error{HTTPStatus: http.StatusUnauthorized, Message: `{"type":"error","error":{"type":"authentication_error","message":"Invalid bearer token"}}`}
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: model, Success: false, Error: refusal})
	refused, _ := m.GetByID(a.ID)
	now := time.Now()
	if listed := SignInListedStatusOf(refused, now); listed.State != SignInRetrying || listed.Reason != SignInReasonUnauthorized {
		t.Fatalf("listed %+v, want retrying", listed)
	}
	if DevyreSignedOut(refused) {
		t.Fatal("a model lookup reads a passing refusal as signed out")
	}
	// A new turn's refusal: reconnecting, back at the router's next try.
	_, err := m.availableAuthsForRouteModel([]*Auth{refused}, "claude", model, now)
	devyreWantReconnecting(t, err, 30*time.Minute)
	// The turn that met the 401 ends reconnecting, never as the refused sign-in.
	tried := map[string]struct{}{refused.ID: {}}
	over := m.devyreLimitOverSignIn(false, refusal, &Error{Code: "auth_not_found", Message: "no auth candidates"}, tried, model)
	devyreWantReconnecting(t, over, 30*time.Minute)

	// Beside an account at its limit: reconnecting, back at the earlier of the two.
	next := time.Now().Add(23 * time.Minute)
	_, _, held := devyreRefusalCandidates(model, next)
	apiRefused := devyreRefusalAPIRefused(model, time.Now().Add(5*time.Minute))
	_, err = NewManager(nil, nil, nil).availableAuthsForRouteModel([]*Auth{apiRefused, held}, "claude", model, time.Now())
	devyreWantReconnecting(t, err, 5*time.Minute)
	if DevyreSignedOut(apiRefused) || devyreSignedOut(apiRefused, model) {
		t.Fatal("a passing refusal is signed out")
	}
	// A sign-in that ended is out for good, as before.
	ended, _ := devyreRefusalRevoked(model, time.Now().Add(5*time.Minute))
	if !DevyreSignedOut(ended) {
		t.Fatal("an ended sign-in is not signed out")
	}
}

// Round 4's attack, minor 3, as its next attack found it (major): a refusal the router keeps
// meeting is a state of its own, never a sign-out. Once the API refused a just-refreshed token at
// two tries in a row, the sign-in is listed as refusing, with the API's answer and since when, held
// or not, a passing refusal all the while, until a request on it works again.
func TestDevyreAnAPIRefusalTheRouterKeepsMeetingIsRefusingNeverEnded(t *testing.T) {
	const model = "model-a"
	auth := devyreRefusalAPIRefused(model, time.Now().Add(30*time.Minute))
	refusal := &Error{HTTPStatus: http.StatusUnauthorized, Message: "authentication_error: Invalid bearer token"}
	at := time.Now()
	devyreNoteAPIRefusal(auth, Result{Error: refusal}, at)
	// The same request again on the same token, or a moment later: the same try.
	devyreNoteAPIRefusal(auth, Result{Error: refusal}, at.Add(time.Minute))
	auth.Metadata["access_token"] = "devyre-test-access-2"
	devyreNoteAPIRefusal(auth, Result{Error: refusal}, at.Add(2*time.Minute))
	if status := SignInListedStatusOf(auth, at.Add(2*time.Minute)); status.State != SignInRetrying || !status.Since.Equal(at) {
		t.Fatalf("after one try: %+v, want retrying since the first refusal", status)
	}
	// The next try, 30 minutes on, its token refreshed: refused again.
	auth.Metadata["access_token"] = "devyre-test-access-3"
	auth.NextRetryAfter = at.Add(61 * time.Minute)
	devyreNoteAPIRefusal(auth, Result{Error: refusal}, at.Add(31*time.Minute))
	status := SignInListedStatusOf(auth, at.Add(31*time.Minute))
	if status.State != SignInRefusing || status.Reason != SignInReasonUnauthorized ||
		!strings.Contains(status.Answer, "Invalid bearer") || !status.Since.Equal(at) || !status.NextTryAt.Equal(auth.NextRetryAfter) {
		t.Fatalf("after two tries: %+v, want refusing since the first, with the API's answer and the next try", status)
	}
	if DevyreSignedOut(auth) || devyreSignedOut(auth, model) {
		t.Fatal("a refusal the router keeps meeting reads as signed out")
	}
	// Past the hold, before the next request: refusing all the same, with no next try to say.
	past := at.Add(70 * time.Minute)
	if status := SignInListedStatusOf(auth, past); status.State != SignInRefusing || !status.NextTryAt.IsZero() {
		t.Fatalf("past the hold: %+v, want refusing with no next try", status)
	}
	if _, passing := devyreAPIRefusalHold(auth, model, past); !passing {
		t.Fatal("past the hold, the refusal is no passing one")
	}
	// A request that works clears it.
	devyreNoteAPIRefusal(auth, Result{Success: true}, at.Add(80*time.Minute))
	if auth.devyreAPIRefused.count != 0 {
		t.Fatal("a request that worked kept the refusals")
	}
}

// The next attack's probe (round2/probes/zz_attack_r2_test.go): a provider's incident that outlasts
// the router's 30-minute hold. Each account read "ended" at the second try, model lookups "no
// models", and the turn that met the 401 then ended on it. Now it stays a passing refusal all
// through, the turn ends reconnecting, and nothing reads as signed out until it works again.
func TestDevyreAnIncidentPastTheHoldSignsNothingOut(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	const model = "model-a"
	m, a := devyreRenewedManager(t, model)
	refusal := &Error{HTTPStatus: http.StatusUnauthorized, Message: `{"type":"error","error":{"type":"authentication_error","message":"Invalid bearer token"}}`}
	// t0: the first turn meets the incident (the request path refreshed the token first).
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: model, Success: false, Error: refusal})
	cur, _ := m.GetByID(a.ID)
	if listed := SignInListedStatusOf(cur, time.Now()); listed.State != SignInRetrying {
		t.Fatalf("t0: listed %+v, want retrying", listed)
	}
	// t0+31m: the hold ended, the router refreshed the token, and the incident refused it again.
	cur.Metadata["access_token"] = "devyre-test-access-refreshed"
	at := cur.devyreAPIRefused.at.Add(31 * time.Minute)
	devyreNoteAPIRefusal(cur, Result{Error: refusal}, at)
	cur.NextRetryAfter = at.Add(30 * time.Minute)
	if cur.ModelStates[model] != nil {
		cur.ModelStates[model].NextRetryAfter = cur.NextRetryAfter
	}
	listed := SignInListedStatusOf(cur, at)
	if listed.State != SignInRefusing || !strings.Contains(listed.Answer, "authentication_error") {
		t.Fatalf("t0+31m: listed %+v, want refusing with the API's answer", listed)
	}
	if try, held := devyreAPIRefusalHold(cur, model, at); !held || !try.Equal(cur.NextRetryAfter) {
		t.Fatalf("t0+31m: passing hold %v until %v, want one until the next try", held, try)
	}
	if DevyreSignedOut(cur) {
		t.Fatal("t0+31m: a model lookup reads the incident as signed out")
	}
	m.mu.Lock()
	m.auths[cur.ID] = cur
	m.mu.Unlock()
	tried := map[string]struct{}{cur.ID: {}}
	over := m.devyreLimitOverSignIn(false, refusal, &Error{Code: "auth_not_found", Message: "no auth candidates"}, tried, model)
	var reconnecting *accountsReconnectingError
	if !errors.As(over, &reconnecting) {
		t.Fatalf("t0+31m: the turn that met the 401 ends with %v, want reconnecting", over)
	}
	// t0+62m, past the hold: refusing still, never ended; the incident over, a request clears it.
	later := at.Add(31 * time.Minute)
	if state := SignInListedStatusOf(cur, later).State; state != SignInRefusing {
		t.Fatalf("t0+62m: listed %q, want refusing", state)
	}
	m.MarkResult(context.Background(), Result{AuthID: cur.ID, Provider: cur.Provider, Model: model, Success: true})
	cleared, _ := m.GetByID(cur.ID)
	if state := SignInListedStatusOf(cleared, time.Now()).State; state != SignInFine {
		t.Fatalf("after a request that worked: listed %q, want fine", state)
	}
}

// The attack on round 4's next fixes (round3/probes/zz_attack_r3_test.go): a refresh while the API
// kept refusing (the loop's, every few hours) cleared the refusal, so the row read signed in, the
// waiting sessions woke, and the next 401 put it back. It stays refusing through the refresh, which
// still lifts the hold for the next try; only a request that works clears it.
func TestDevyreAKeptRefusalStaysThroughARefresh(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	const model = "model-a"
	m, a := devyreRenewedManager(t, model)
	refusal := &Error{HTTPStatus: http.StatusUnauthorized, Message: "authentication_error: Invalid bearer token"}
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: model, Success: false, Error: refusal})
	cur, _ := m.GetByID(a.ID)
	// The second try, 31 minutes on, on a refreshed token, as MarkResult notes it.
	cur.Metadata["access_token"] = "devyre-test-access-refreshed"
	devyreNoteAPIRefusal(cur, Result{Error: refusal}, cur.devyreAPIRefused.at.Add(31*time.Minute))
	devyreNoteAPIRefusalHeld(cur, Result{Error: refusal})
	m.mu.Lock()
	m.auths[cur.ID] = cur
	m.mu.Unlock()
	if state := SignInListedStatusOf(cur, time.Now()).State; state != SignInRefusing {
		t.Fatalf("before the refresh: listed %q, want refusing", state)
	}
	// A refresh: new tokens, the hold lifted for the next try.
	refreshed := cur.Clone()
	refreshed.Metadata["access_token"] = "devyre-test-access-after-refresh"
	refreshed.Metadata["refresh_token"] = "devyre-test-refresh-2"
	if _, err := m.Update(WithSkipPersist(context.Background()), refreshed); err != nil {
		t.Fatal(err)
	}
	after, _ := m.GetByID(cur.ID)
	if after.Unavailable {
		t.Fatal("the refresh left the credential held: no next try could be made")
	}
	if listed := SignInListedStatusOf(after, time.Now()); listed.State != SignInRefusing || !listed.NextTryAt.IsZero() {
		t.Fatalf("after the refresh: listed %+v, want refusing with no hold", listed)
	}
	if DevyreSignedOut(after) {
		t.Fatal("after the refresh, a model lookup reads it as signed out")
	}
	// A request that works clears it.
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: model, Success: true})
	cleared, _ := m.GetByID(a.ID)
	if state := SignInListedStatusOf(cleared, time.Now()).State; state != SignInFine {
		t.Fatalf("after a request that worked: listed %q, want fine", state)
	}
	// A refusal of one model alone, at two tries, is listed for no account once its hold lifts.
	one := devyreRefusalAPIRefused(model, time.Now().Add(30*time.Minute))
	one.Unavailable, one.LastError = false, nil
	at := time.Now()
	devyreNoteAPIRefusal(one, Result{Error: refusal}, at)
	devyreNoteAPIRefusalHeld(one, Result{Error: refusal})
	one.Metadata["access_token"] = "devyre-test-access-2"
	devyreNoteAPIRefusal(one, Result{Error: refusal}, at.Add(31*time.Minute))
	devyreNoteAPIRefusalHeld(one, Result{Error: refusal})
	if state := SignInListedStatusOf(one, at.Add(31*time.Minute)).State; state != SignInFine {
		t.Fatalf("one model's refusal: listed %q, want nothing", state)
	}
}

// The attack on round 4's next fixes: a long refusal's turn, past the app's waits, ended on this
// refusal's words, which said every access token ran out. It names the cause the router knows:
// the provider refusing the accounts' requests, or a token it renews.
func TestDevyreAReconnectingRefusalNamesItsCause(t *testing.T) {
	const model = "model-a"
	m := NewManager(nil, nil, nil)
	refused := devyreRefusalAPIRefused(model, time.Now().Add(5*time.Minute))
	refused.Metadata["refresh_token"] = "devyre-test-refresh"
	_, err := m.availableAuthsForRouteModel([]*Auth{refused}, "claude", model, time.Now())
	devyreWantReconnecting(t, err, 5*time.Minute)
	if text := err.Error(); !strings.Contains(text, "the provider refuses its requests, accounts_refused") ||
		!strings.Contains(text, `"reason":"accounts_refused"`) || strings.Contains(text, "access token ran out") {
		t.Fatalf("a refusal says %s, want its cause", text)
	}
	renewing := devyreRefusalReconnecting("devyre-cause-renewing", time.Now().Add(time.Minute))
	_, err = m.availableAuthsForRouteModel([]*Auth{renewing}, "claude", model, time.Now())
	devyreWantReconnecting(t, err, time.Minute)
	if text := err.Error(); !strings.Contains(text, "its access token ran out and the router renews it") || strings.Contains(text, "accounts_refused") {
		t.Fatalf("a token renewed says %s, want its cause", text)
	}
	// One of each: the refusal is no longer the cause of all of them.
	_, err = m.availableAuthsForRouteModel([]*Auth{refused, renewing}, "claude", model, time.Now())
	if text := err.Error(); strings.Contains(text, "accounts_refused") {
		t.Fatalf("a refusal and a token renewed say %s, want the token's", text)
	}
}
