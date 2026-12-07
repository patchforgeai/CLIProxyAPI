package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
)

// The probe of 2026-11-26: StopAutoRefresh returned in 49 µs with a refresh on the wire and
// nothing saved. Now a shutdown waits for it, and its answer is saved.
func TestDevyreAShutdownWaitsForTheRefreshInFlight(t *testing.T) {
	store := newMemoryAuthTestStore()
	manager := NewManager(store, &RoundRobinSelector{}, nil)
	executor := &followingExecutor{schedulerProviderTestExecutor: schedulerProviderTestExecutor{provider: "claude"}, store: store, started: make(chan struct{}), release: make(chan struct{})}
	manager.RegisterExecutor(executor)
	auth := refreshableAuth("claude-a.json")
	auth.Metadata["refresh_interval_seconds"] = 1 // due at once, without a provider's lead
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	manager.StartAutoRefresh(context.Background(), 10*time.Millisecond)
	select {
	case <-executor.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the refresh never started")
	}
	manager.StopAutoRefresh()
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(executor.release)
	}()
	if left := manager.DrainRefreshes(5 * time.Second); len(left) != 0 {
		t.Fatalf("still in flight after the drain: %v", left)
	}
	if got := savedRefreshToken(store, "claude-a.json"); got != "rotated-refresh" {
		t.Fatalf("saved %q at shutdown, want the rotated token", got)
	}
}

func TestDevyreAShutdownWaitsABoundedWhile(t *testing.T) {
	store := newMemoryAuthTestStore()
	manager := NewManager(store, &RoundRobinSelector{}, nil)
	executor := &followingExecutor{schedulerProviderTestExecutor: schedulerProviderTestExecutor{provider: "claude"}, store: store, started: make(chan struct{}), release: make(chan struct{})}
	manager.RegisterExecutor(executor)
	if _, err := manager.Register(context.Background(), refreshableAuth("claude-a.json")); err != nil {
		t.Fatal(err)
	}
	if left := manager.DrainRefreshes(time.Second); len(left) != 0 {
		t.Fatalf("a drain with nothing in flight found %v", left)
	}
	done := make(chan struct{})
	go func() {
		manager.refreshAuth(context.Background(), "claude-a.json")
		close(done)
	}()
	<-executor.started
	started := time.Now()
	left := manager.DrainRefreshes(30 * time.Millisecond)
	if len(left) != 1 || left[0] != "claude-a.json" {
		t.Fatalf("left in flight = %v, want the one held", left)
	}
	if waited := time.Since(started); waited > time.Second {
		t.Fatalf("the drain waited %s past its bound", waited)
	}
	close(executor.release)
	<-done
}

// Round 15 of Anvil's convenience audit, A/B's F6: a restart for an update gave the refreshes in
// flight the 2 s an unplanned stop gets, and one slower than that was cut on the wire, its
// single-use refresh token spent for an answer nobody saved. Before a planned stop no refresh
// starts, and those in flight are waited for up to their own limit.
func TestDevyreAPlannedStopStartsNoRefreshAndWaitsForThoseInFlight(t *testing.T) {
	t.Cleanup(func() { devyrePlannedStop.Store(false) })
	if DrainWait() != RefreshDrainWait {
		t.Fatalf("an unplanned stop waits %s, want %s", DrainWait(), RefreshDrainWait)
	}
	store := newMemoryAuthTestStore()
	manager := NewManager(store, &RoundRobinSelector{}, nil)
	executor := &followingExecutor{schedulerProviderTestExecutor: schedulerProviderTestExecutor{provider: "claude"}, store: store, started: make(chan struct{}), release: make(chan struct{})}
	manager.RegisterExecutor(executor)
	for _, id := range []string{"claude-a.json", "claude-b.json"} {
		if _, err := manager.Register(context.Background(), refreshableAuth(id)); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() {
		manager.refreshAuth(context.Background(), "claude-a.json")
		close(done)
	}()
	<-executor.started
	if got := manager.RefreshesInFlight(); got != 1 {
		t.Fatalf("refreshes in flight = %d, want 1", got)
	}

	PlanStop()
	if DrainWait() != PlannedRefreshDrainWait || PlannedRefreshDrainWait <= 30*time.Second {
		t.Fatalf("a planned stop waits %s, want a refresh's own 30 s and its save", DrainWait())
	}
	// A refresh asked for now is never sent: its token stays for the router after this one.
	if _, err := manager.refreshAuthForRequest(context.Background(), "claude-b.json", ""); !errors.Is(err, ErrStopping) || !errors.Is(err, tokenrefresh.ErrNotSent) {
		t.Fatalf("a refresh after the planned stop began: %v, want ErrStopping (not sent)", err)
	}
	if got := savedRefreshToken(store, "claude-b.json"); got == "rotated-refresh" {
		t.Fatal("a refresh after the planned stop began was made")
	}
	// The one in flight takes longer than an unplanned stop's wait, and lands.
	go func() {
		time.Sleep(RefreshDrainWait + 500*time.Millisecond)
		close(executor.release)
	}()
	if left := manager.DrainRefreshes(DrainWait()); len(left) != 0 {
		t.Fatalf("still in flight after the planned drain: %v", left)
	}
	<-done
	if got := savedRefreshToken(store, "claude-a.json"); got != "rotated-refresh" {
		t.Fatalf("saved %q at the planned stop, want the rotated token", got)
	}
	if got := manager.RefreshesInFlight(); got != 0 {
		t.Fatalf("refreshes in flight once it landed = %d, want 0", got)
	}
}
