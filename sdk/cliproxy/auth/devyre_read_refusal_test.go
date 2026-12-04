package auth

import (
	"context"
	"testing"
	"time"
)

// devyre: an account's own reads meet its token's refusal as a request does (devyre_read_refusal.go;
// round 9 of Anvil's convenience audit, X-A1: ChatGPT refused a Mac's ChatGPT account's token on
// every read for hours, while it was listed as fine and nothing renewed it).

// devyreReadFixture is a ChatGPT credential whose token the API refuses ("stale-access-token"),
// with an executor whose renewals hand out the tokens of renewals in turn.
func devyreReadFixture(t *testing.T, renewals ...string) (*Manager, *unauthorizedRefreshExecutor, *Auth) {
	t.Helper()
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	auth := &Auth{
		ID:       "chatgpt-read",
		Provider: "codex",
		Metadata: map[string]any{
			"access_token":  "stale-access-token",
			"refresh_token": "read-refresh-token",
			"expired":       time.Now().Add(6 * 24 * time.Hour).UTC().Format(time.RFC3339),
		},
	}
	executor := &unauthorizedRefreshExecutor{id: "codex", refreshTokens: map[string]string{}}
	next := 0
	if len(renewals) > 0 {
		executor.refreshTokens[auth.ID] = renewals[0]
	}
	executor.onRefresh = func() {
		next++
		if next < len(renewals) {
			executor.refreshTokens[auth.ID] = renewals[next]
		}
	}
	m := NewManager(nil, nil, nil)
	m.RegisterExecutor(executor)
	if _, err := m.Register(context.Background(), auth); err != nil {
		t.Fatalf("register: %v", err)
	}
	held, _ := m.GetByID(auth.ID)
	return m, executor, held
}

const invalidated = "Your authentication token has been invalidated. Please try signing in again."

// A read refused on a live token renews it once, and the read made again with the renewed token
// that works leaves the sign-in fine.
func TestDevyreAReadTheAPIRefusedRenewsTheTokenOnceAndReadsAgain(t *testing.T) {
	m, executor, read := devyreReadFixture(t, "fresh-access-token")
	renewed, ok := m.RenewForRead(context.Background(), read)
	if !ok || authAccessToken(renewed) != "fresh-access-token" || executor.RefreshCalls() != 1 {
		t.Fatalf("renewed %v with %q after %d refreshes, want the fresh token after one", ok, authAccessToken(renewed), executor.RefreshCalls())
	}
	// Another read refused on the old token meanwhile reads again with the renewed one, renewing nothing.
	again, ok := m.RenewForRead(context.Background(), read)
	if !ok || authAccessToken(again) != "fresh-access-token" || executor.RefreshCalls() != 1 {
		t.Fatalf("a second read of the old token: %v %q after %d refreshes", ok, authAccessToken(again), executor.RefreshCalls())
	}
	// Its 401 says nothing now: the credential holds another token.
	m.NoteReadRefused(context.Background(), read, invalidated)
	m.NoteReadAnswered(context.Background(), renewed)
	current, _ := m.GetByID(read.ID)
	if status := SignInListedStatusOf(current, time.Now()); status.State != SignInFine || current.Unavailable {
		t.Fatalf("listed %+v (unavailable %v), want fine", status, current.Unavailable)
	}
}

// A renewed token the API refuses too is held and listed as a request's refusal is: retrying
// `unauthorized` until the next try, which renews it; refusing once it refused a just-renewed token
// at two tries; never ended. A read that works on the token then clears it.
func TestDevyreAReadRefusedAfterItsRenewalIsListedAsARequestsRefusalIs(t *testing.T) {
	m, executor, read := devyreReadFixture(t, "fresh-1", "fresh-2")
	renewed, ok := m.RenewForRead(context.Background(), read)
	if !ok {
		t.Fatal("not renewed")
	}
	m.NoteReadRefused(context.Background(), renewed, invalidated)
	held, _ := m.GetByID(read.ID)
	status := SignInListedStatusOf(held, time.Now())
	if status.State != SignInRetrying || status.Reason != SignInReasonUnauthorized ||
		status.NextTryAt.Before(time.Now().Add(25*time.Minute)) || status.Answer != invalidated {
		t.Fatalf("listed %+v, want retrying at the next try with the API's answer", status)
	}
	if !held.Unavailable || hasEndedSignIn(held) {
		t.Fatalf("unavailable %v, ended %v: want held, never ended", held.Unavailable, hasEndedSignIn(held))
	}
	if _, passing := devyreAPIRefusalHold(held, "", time.Now()); !passing {
		t.Fatal("routing does not read the hold as a passing refusal")
	}
	// While held, a read's 401 renews nothing and moves nothing.
	if _, ok := m.RenewForRead(context.Background(), renewed); ok || executor.RefreshCalls() != 1 {
		t.Fatalf("renewed again while held (%d refreshes)", executor.RefreshCalls())
	}
	m.NoteReadRefused(context.Background(), renewed, invalidated)
	if same, _ := m.GetByID(read.ID); !same.NextRetryAfter.Equal(held.NextRetryAfter) {
		t.Fatalf("the hold moved from %v to %v", held.NextRetryAfter, same.NextRetryAfter)
	}

	// Its next try, past the hold: renewed once more, refused again, it is refusing since the first.
	m.mu.Lock()
	m.auths[read.ID].NextRetryAfter = time.Now().Add(-time.Second)
	m.auths[read.ID].devyreAPIRefused.at = time.Now().Add(-apiRefusalTryGap - time.Minute)
	m.mu.Unlock()
	current, _ := m.GetByID(read.ID)
	second, ok := m.RenewForRead(context.Background(), current)
	if !ok || authAccessToken(second) != "fresh-2" || executor.RefreshCalls() != 2 {
		t.Fatalf("the next try renewed %v with %q (%d refreshes)", ok, authAccessToken(second), executor.RefreshCalls())
	}
	m.NoteReadRefused(context.Background(), second, invalidated)
	refusing, _ := m.GetByID(read.ID)
	if status := SignInListedStatusOf(refusing, time.Now()); status.State != SignInRefusing || status.Reason != SignInReasonUnauthorized {
		t.Fatalf("listed %+v, want refusing", status)
	}
	if _, kept := APIRefusedSince(refusing); !kept || hasEndedSignIn(refusing) {
		t.Fatalf("since kept %v, ended %v", kept, hasEndedSignIn(refusing))
	}

	// A read that works on its token: the API takes it, nothing holds it.
	m.NoteReadAnswered(context.Background(), second)
	fine, _ := m.GetByID(read.ID)
	if status := SignInListedStatusOf(fine, time.Now()); status.State != SignInFine || fine.Unavailable {
		t.Fatalf("after a read that worked: listed %+v, unavailable %v", status, fine.Unavailable)
	}
	if _, kept := APIRefusedSince(fine); kept {
		t.Fatal("since when it was refused is still kept")
	}
}

// Only the token endpoint's own refusal of the renewal ends the sign-in.
func TestDevyreAReadsRenewalTheTokenEndpointRefusesEndsTheSignIn(t *testing.T) {
	m, executor, read := devyreReadFixture(t)
	executor.refreshFail = true
	if _, ok := m.RenewForRead(context.Background(), read); ok {
		t.Fatal("read again after a refused renewal")
	}
	m.NoteReadRefused(context.Background(), read, invalidated)
	ended, _ := m.GetByID(read.ID)
	if status := SignInListedStatusOf(ended, time.Now()); status.State != SignInEnded {
		t.Fatalf("listed %+v, want ended", status)
	}
}

// A token that ran out says nothing by its 401: the refresh loop renews it, after a wake once the
// network answers, and no read renews it ahead of that; nor does an API key's 401 say anything.
func TestDevyreARefusedReadOfATokenThatRanOutOrAKeyChangesNothing(t *testing.T) {
	m, executor, read := devyreReadFixture(t, "fresh-access-token")
	m.mu.Lock()
	m.auths[read.ID].Metadata["expired"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	m.mu.Unlock()
	ran, _ := m.GetByID(read.ID)
	if _, ok := m.RenewForRead(context.Background(), ran); ok || executor.RefreshCalls() != 0 {
		t.Fatalf("renewed a token that ran out (%d refreshes)", executor.RefreshCalls())
	}
	m.NoteReadRefused(context.Background(), ran, invalidated)
	if after, _ := m.GetByID(read.ID); after.Unavailable || after.devyreAPIRefused.count != 0 {
		t.Fatalf("a token that ran out was held: %+v", after.devyreAPIRefused)
	}

	// An inference-only token's read may be outside its scope: its requests alone judge it.
	long := &Auth{ID: "claude-long-read", Provider: "claude", Metadata: map[string]any{
		"access_token": "long-token",
		"scope":        "user:inference",
		"expired":      time.Now().Add(300 * 24 * time.Hour).UTC().Format(time.RFC3339),
	}}
	if _, err := m.Register(context.Background(), long); err != nil {
		t.Fatalf("register: %v", err)
	}
	if !InferenceOnly(long) {
		t.Fatal("the stand-in is no inference-only token")
	}
	if _, ok := m.RenewForRead(context.Background(), long); ok {
		t.Fatal("an inference-only token was renewed for a read")
	}
	m.NoteReadRefused(context.Background(), long, invalidated)
	if after, _ := m.GetByID(long.ID); after.Unavailable || after.LastError != nil {
		t.Fatalf("an inference-only token's read refusal held it: %+v", after.LastError)
	}

	key := &Auth{ID: "key-read", Provider: "codex", Attributes: map[string]string{"api_key": "sk-test"}, Metadata: map[string]any{"access_token": "sk-test"}}
	if _, err := m.Register(context.Background(), key); err != nil {
		t.Fatalf("register: %v", err)
	}
	m.NoteReadRefused(context.Background(), key, invalidated)
	if after, _ := m.GetByID(key.ID); after.Unavailable || after.LastError != nil {
		t.Fatalf("an API key's read refusal held it: %+v", after.LastError)
	}
}
