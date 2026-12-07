package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
)

// Round 14 of Anvil's convenience audit, A/B's F2: a refresh the token endpoint refused in words
// that end nothing (a 403 of its own, an unknown 4xx) was retried every five minutes for good, the
// account reading "Reconnecting" with no sign-in offered. The run of the same refusal is kept, in
// the token file, from its first one; an answer that refuses nothing or none at all keeps it as
// it was, another 4xx starts it again, and a refresh that works or a sign-in that ends forgets it.
func TestDevyreARefreshRefusedTheSameWayIsKeptSinceItBegan(t *testing.T) {
	forbidden := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindForbidden, Status: http.StatusForbidden, Code: "permission_error", Description: "This organization has been disabled."}
	server := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindServer, Status: http.StatusServiceUnavailable}
	unreachable := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindUnreachable, Err: errors.New("dial tcp: no route to host")}
	limited := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindRateLimited, Status: http.StatusTooManyRequests, Wait: time.Minute}
	rejected := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindRejected, Status: http.StatusBadRequest, Code: "invalid_request"}
	manager, _, store, auth := signInTestManager(t, -time.Hour, forbidden, server, unreachable, limited, forbidden, rejected)

	due := func() {
		manager.mu.Lock()
		manager.auths[auth.ID].NextRefreshAfter = time.Now().Add(-time.Second)
		manager.mu.Unlock()
	}
	refresh := func() *Auth {
		due()
		manager.refreshAuth(context.Background(), auth.ID)
		return currentAuth(t, manager, auth.ID)
	}

	first := refresh()
	run, ok := RefreshRefusedOf(first)
	since := run.Since
	if !ok || run.Status != http.StatusForbidden || time.Since(since) > time.Minute {
		t.Fatalf("after a 403: refused %+v (%t), want 403 since now", run, ok)
	}
	if saved := store.last(auth.ID); saved == nil {
		t.Fatal("the run's start was not written to the token file")
	} else if kept, ok := RefreshRefusedOf(saved); !ok || kept != run {
		t.Fatalf("the token file keeps %+v (%t), want the run's %+v", kept, ok, run)
	}
	// A 5xx, no answer at all, a 429, and the same 403 again: the run goes on from its start.
	for i := 0; i < 4; i++ {
		got := refresh()
		if now, kept := RefreshRefusedOf(got); !kept || now.Status != http.StatusForbidden || !now.Since.Equal(since) {
			t.Fatalf("failure %d: refused %+v (%t), want the 403's run since %s", i+2, now, kept, since)
		}
		if listed := SignInStatusOf(got); listed.State != SignInRetrying {
			t.Fatalf("failure %d: sign-in %+v, want retrying: never an end", i+2, listed)
		}
	}
	// A refusal in other words starts it again, with its own status.
	got := refresh()
	if now, kept := RefreshRefusedOf(got); !kept || now.Status != http.StatusBadRequest || now.Refusal == run.Refusal {
		t.Fatalf("after a 400 of other words: refused %+v (%t), want the run started again with 400", now, kept)
	}
	// A refresh that works forgets it, in memory and in the file.
	got = refresh()
	if _, kept := RefreshRefusedOf(got); kept || SignInStatusOf(got).State != SignInFine {
		t.Fatalf("after a refresh that worked: still refused (%t), sign-in %+v", kept, SignInStatusOf(got))
	}
	if _, kept := RefreshRefusedOf(store.last(auth.ID)); kept {
		t.Fatal("the token file still keeps the run after a refresh that worked")
	}
}

func TestDevyreAnEndForgetsTheRunOfRefusals(t *testing.T) {
	rejected := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindRejected, Status: http.StatusUnauthorized}
	manager, _, store, auth := signInTestManager(t, -time.Hour, rejected, claudeTimeLimit)
	manager.refreshAuth(context.Background(), auth.ID)
	if _, kept := RefreshRefusedOf(currentAuth(t, manager, auth.ID)); !kept {
		t.Fatal("a 401 without an invalid grant started no run")
	}
	manager.mu.Lock()
	manager.auths[auth.ID].NextRefreshAfter = time.Now().Add(-time.Second)
	manager.mu.Unlock()
	manager.refreshAuth(context.Background(), auth.ID)
	got := currentAuth(t, manager, auth.ID)
	if !hasEndedSignIn(got) {
		t.Fatalf("sign-in %+v, want ended at its time limit", SignInStatusOf(got))
	}
	if _, kept := RefreshRefusedOf(got); kept {
		t.Fatal("an ended sign-in keeps its run of refusals")
	}
	if _, kept := RefreshRefusedOf(store.last(auth.ID)); kept {
		t.Fatal("the token file of an ended sign-in keeps its run of refusals")
	}
}

// The same tokens read again keep the run (the router's own write, read back); a new sign-in's are
// a new chance and take none of it.
func TestDevyreTheRunOfRefusalsIsTheSignInsOwn(t *testing.T) {
	forbidden := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindForbidden, Status: http.StatusForbidden}
	manager, _, _, auth := signInTestManager(t, -time.Hour, forbidden)
	manager.refreshAuth(context.Background(), auth.ID)
	refused := currentAuth(t, manager, auth.ID)
	run, _ := RefreshRefusedOf(refused)
	since := run.Since

	// Read again with what its file said before the write landed: the same tokens keep the run.
	echo := &Auth{ID: auth.ID, Provider: "claude", Status: StatusActive, Metadata: map[string]any{}}
	for key, value := range refused.Metadata {
		if key != MetadataRefreshRefused {
			echo.Metadata[key] = value
		}
	}
	if _, err := manager.Update(context.Background(), echo); err != nil {
		t.Fatal(err)
	}
	if again, kept := RefreshRefusedOf(currentAuth(t, manager, auth.ID)); !kept || !again.Since.Equal(since) {
		t.Fatalf("the same tokens read again: refused %+v (%t), want since %s", again, kept, since)
	}
	if !IsAuthTokenPayloadKey(MetadataRefreshRefused) {
		t.Fatal("a new sign-in would take the run of the one it replaces")
	}
	fresh := &Auth{ID: auth.ID, Provider: "claude", Status: StatusActive, Metadata: map[string]any{
		"type": "claude", "email": "user@example.com", "access_token": "new-sign-in-access", "refresh_token": "new-sign-in-refresh",
		"expired": time.Now().Add(8 * time.Hour).Format(time.RFC3339),
	}}
	if _, err := manager.Update(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	if _, kept := RefreshRefusedOf(currentAuth(t, manager, auth.ID)); kept {
		t.Fatal("a new sign-in took the run of refusals of the one it replaced")
	}
}

// The review of round 14: two 4xx codes taking turns started the run again at every try, and one
// stray refusal followed by hours of no answer counted as hours of refusals. A run is named by its
// words, whatever 4xx carries them, and keeps its latest refusal beside its first.
func TestDevyreARunOfRefusalsIsNamedByItsWordsAndKeepsItsLatest(t *testing.T) {
	start := time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC)
	auth := &Auth{Provider: "claude", Metadata: map[string]any{}}
	refuse := func(kind tokenrefresh.Kind, status int, words string, at time.Time) (RefreshRefusal, bool) {
		changed := noteRefreshRefusal(auth, refreshOutcome{kind: kind, status: status, words: words}, at)
		run, _ := RefreshRefusedOf(auth)
		return run, changed
	}
	disabled := "This organization has been disabled."
	first, _ := refuse(tokenrefresh.KindForbidden, http.StatusForbidden, disabled, start)
	// The same words in a 400 and a 401: one run, its latest kept, its 4xx the latest's.
	run, changed := refuse(tokenrefresh.KindRejected, http.StatusBadRequest, "  THIS organization   has been disabled. ", start.Add(20*time.Minute))
	if !changed || !run.Since.Equal(start) || !run.Last.Equal(start.Add(20*time.Minute)) || run.Status != http.StatusBadRequest || run.Refusal != first.Refusal {
		t.Fatalf("the same words in a 400: %+v (written %t), want the run from 02:00 to 02:20", run, changed)
	}
	run, _ = refuse(tokenrefresh.KindRejected, http.StatusUnauthorized, disabled, start.Add(6*time.Hour))
	if !run.Since.Equal(start) || !run.Last.Equal(start.Add(6*time.Hour)) {
		t.Fatalf("the same words in a 401 six hours on: %+v, want the run from 02:00 to 08:00", run)
	}
	// The same refusal again within 15 minutes of the latest kept: nothing written.
	if _, changed := refuse(tokenrefresh.KindRejected, http.StatusUnauthorized, disabled, start.Add(6*time.Hour+5*time.Minute)); changed {
		t.Fatal("the token file was written at every try of the same refusal")
	}
	// The words keep nothing of themselves in the file.
	for key, value := range auth.Metadata[MetadataRefreshRefused].(map[string]any) {
		if text, ok := value.(string); ok && strings.Contains(strings.ToLower(text), "organization") {
			t.Fatalf("the token file keeps the refusal's words in %q", key)
		}
	}
	// Wordless refusals are one run whatever their 4xx: codes taking turns go on with it.
	auth = &Auth{Provider: "claude", Metadata: map[string]any{}}
	refuse(tokenrefresh.KindForbidden, http.StatusForbidden, "", start)
	for i := 1; i <= 4; i++ {
		status := http.StatusBadRequest
		if i%2 == 0 {
			status = http.StatusForbidden
		}
		run, _ = refuse(tokenrefresh.KindRejected, status, "", start.Add(time.Duration(i)*90*time.Minute))
	}
	if !run.Since.Equal(start) || !run.Last.Equal(start.Add(6*time.Hour)) {
		t.Fatalf("400s and 403s taking turns: %+v, want one run from 02:00 to 08:00", run)
	}
	// Other words start it again.
	run, _ = refuse(tokenrefresh.KindRejected, http.StatusBadRequest, "invalid_request", start.Add(7*time.Hour))
	if !run.Since.Equal(start.Add(7 * time.Hour)) {
		t.Fatalf("a refusal of other words: %+v, want a run started again at 09:00", run)
	}
	// One stray refusal and hours of no answer: its latest stays its first.
	auth = &Auth{Provider: "claude", Metadata: map[string]any{}}
	refuse(tokenrefresh.KindForbidden, http.StatusForbidden, disabled, start)
	for _, kind := range []tokenrefresh.Kind{tokenrefresh.KindServer, tokenrefresh.KindUnreachable, tokenrefresh.KindRateLimited} {
		refuse(kind, http.StatusServiceUnavailable, "", start.Add(7*time.Hour))
	}
	if run, _ = RefreshRefusedOf(auth); !run.Last.Equal(start) {
		t.Fatalf("a stray refusal and hours of no answer: %+v, want its latest at its first", run)
	}
}

// A run is named by the OAuth error's code, so a description that carries a request's own id or a
// time never starts it again at each try; by the description where the error names no code.
func TestDevyreARefusalIsNamedByItsErrorCode(t *testing.T) {
	words := func(code, description string) string {
		return refreshOutcomeOf(&tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindRejected, Status: http.StatusBadRequest, Code: code, Description: description}).words
	}
	if a, b := words("invalid_request", "Request req_01 refused"), words("invalid_request", "Request req_02 refused"); a != b {
		t.Fatalf("one code of two descriptions named %q and %q, want one run", a, b)
	}
	// Round 14's second review: a description with no code, new at each try, never made a run of
	// hours. Such refusals are one run, with the wordless.
	if a, b := words("", "Refused at 02:00"), words("", "Refused at 02:05"); a != b || a != "" {
		t.Fatalf("two descriptions with no code named %q and %q, want one wordless run", a, b)
	}
	if a := words("", ""); a != "" {
		t.Fatalf("a wordless refusal named %q", a)
	}
}
