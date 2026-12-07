package cliproxy

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/authdir"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyre: a second router on the same auth folder (an old one still exiting) waits for it, and
// does not start beside it.
func TestDevyreASecondRouterDoesNotStartBesideTheFirst(t *testing.T) {
	wait := authDirHoldWait
	authDirHoldWait = 200 * time.Millisecond
	t.Cleanup(func() { authDirHoldWait = wait })
	dir := t.TempDir()
	first := &Service{cfg: &config.Config{AuthDir: dir}}
	if err := first.devyreHoldAuthDir(); err != nil {
		t.Fatal(err)
	}
	second := &Service{cfg: &config.Config{AuthDir: dir}}
	if err := second.devyreHoldAuthDir(); !errors.Is(err, authdir.ErrHeld) {
		t.Fatalf("a second router: %v, want ErrHeld", err)
	}
	first.devyreReleaseAuthDir()
	if err := second.devyreHoldAuthDir(); err != nil {
		t.Fatalf("once the first let go: %v", err)
	}
	second.devyreReleaseAuthDir()
}

// Where the auth folder's filesystem takes no lock, the router runs without one, as before.
func TestDevyreAFolderThatTakesNoLockRunsWithoutOne(t *testing.T) {
	acquire := acquireAuthDir
	acquireAuthDir = func(string, time.Duration) (*authdir.Lock, error) {
		return nil, fmt.Errorf("authdir: lock: %w", authdir.ErrUnsupported)
	}
	t.Cleanup(func() {
		acquireAuthDir = acquire
		authdir.SetUnheld(false)
	})
	service := &Service{cfg: &config.Config{AuthDir: t.TempDir()}}
	if err := service.devyreHoldAuthDir(); err != nil {
		t.Fatalf("a folder without locks: %v, want to run without one", err)
	}
	if service.devyreAuthDir != nil {
		t.Fatal("a hold was kept where none was taken")
	}
	// Said for the person too, by the credentials listing (Anvil's round 5 audit, A4).
	if !authdir.Unheld() {
		t.Fatal("running without a hold is not said")
	}
}

// Round 15 of Anvil's convenience audit, the review of A/B's F6: a planned stop said it drained
// for 31 s whether or not a refresh was in flight, and its supervisor left a router that then hung
// in a later step of its stop, holding the folder. It now says a drain only while refreshes are in
// flight.
func TestDevyreAPlannedStopSaysNoDrainWithNoRefreshInFlight(t *testing.T) {
	planned, wait := stopIsPlanned, drainWait
	stopIsPlanned = func() bool { return true }
	drainWait = func() time.Duration { return coreauth.PlannedRefreshDrainWait }
	t.Cleanup(func() { stopIsPlanned, drainWait = planned, wait })
	cfg := &config.Config{AuthDir: t.TempDir()}
	service := &Service{cfg: cfg, coreManager: coreauth.NewManager(nil, nil, nil)}
	if err := service.devyreHoldAuthDir(); err != nil {
		t.Fatal(err)
	}
	defer service.devyreReleaseAuthDir()
	started := time.Now()
	service.devyreSettleCredentials()
	if took := time.Since(started); took > time.Second {
		t.Fatalf("the stop waited %s with no refresh in flight", took)
	}
	if holder, named := authdir.ReadHolder(cfg.AuthDir); !named || holder.DrainingUntil != "" {
		t.Fatalf("the holder = %+v (named %v), want it named and saying no drain", holder, named)
	}
}

// The lock file's longest drain is the planned stop's.
func TestDevyreTheLongestDrainIsThePlannedStops(t *testing.T) {
	if authdir.LongestDrain != coreauth.PlannedRefreshDrainWait {
		t.Fatalf("authdir.LongestDrain = %s, coreauth.PlannedRefreshDrainWait = %s: one drain", authdir.LongestDrain, coreauth.PlannedRefreshDrainWait)
	}
}
