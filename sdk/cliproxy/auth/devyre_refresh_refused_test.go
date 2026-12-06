package auth

import (
	"context"
	"errors"
	"net/http"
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
	status, since, ok := RefreshRefusedOf(first)
	if !ok || status != http.StatusForbidden || time.Since(since) > time.Minute {
		t.Fatalf("after a 403: refused %d since %s (%t), want 403 since now", status, since, ok)
	}
	if saved := store.last(auth.ID); saved == nil {
		t.Fatal("the run's start was not written to the token file")
	} else if savedStatus, savedSince, kept := RefreshRefusedOf(saved); !kept || savedStatus != status || !savedSince.Equal(since) {
		t.Fatalf("the token file keeps %d since %s (%t), want the run's", savedStatus, savedSince, kept)
	}
	// A 5xx, no answer at all, a 429, and the same 403 again: the run goes on from its start.
	for i := 0; i < 4; i++ {
		got := refresh()
		if s, at, kept := RefreshRefusedOf(got); !kept || s != http.StatusForbidden || !at.Equal(since) {
			t.Fatalf("failure %d: refused %d since %s (%t), want the 403's run since %s", i+2, s, at, kept, since)
		}
		if listed := SignInStatusOf(got); listed.State != SignInRetrying {
			t.Fatalf("failure %d: sign-in %+v, want retrying: never an end", i+2, listed)
		}
	}
	// Another 4xx starts it again, with its own status.
	got := refresh()
	if s, _, kept := RefreshRefusedOf(got); !kept || s != http.StatusBadRequest {
		t.Fatalf("after a 400: refused %d (%t), want the run started again with 400", s, kept)
	}
	// A refresh that works forgets it, in memory and in the file.
	got = refresh()
	if _, _, kept := RefreshRefusedOf(got); kept || SignInStatusOf(got).State != SignInFine {
		t.Fatalf("after a refresh that worked: still refused (%t), sign-in %+v", kept, SignInStatusOf(got))
	}
	if _, _, kept := RefreshRefusedOf(store.last(auth.ID)); kept {
		t.Fatal("the token file still keeps the run after a refresh that worked")
	}
}

func TestDevyreAnEndForgetsTheRunOfRefusals(t *testing.T) {
	rejected := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindRejected, Status: http.StatusUnauthorized}
	manager, _, store, auth := signInTestManager(t, -time.Hour, rejected, claudeTimeLimit)
	manager.refreshAuth(context.Background(), auth.ID)
	if _, _, kept := RefreshRefusedOf(currentAuth(t, manager, auth.ID)); !kept {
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
	if _, _, kept := RefreshRefusedOf(got); kept {
		t.Fatal("an ended sign-in keeps its run of refusals")
	}
	if _, _, kept := RefreshRefusedOf(store.last(auth.ID)); kept {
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
	_, since, _ := RefreshRefusedOf(refused)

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
	if _, at, kept := RefreshRefusedOf(currentAuth(t, manager, auth.ID)); !kept || !at.Equal(since) {
		t.Fatalf("the same tokens read again: refused since %s (%t), want since %s", at, kept, since)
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
	if _, _, kept := RefreshRefusedOf(currentAuth(t, manager, auth.ID)); kept {
		t.Fatal("a new sign-in took the run of refusals of the one it replaced")
	}
}
