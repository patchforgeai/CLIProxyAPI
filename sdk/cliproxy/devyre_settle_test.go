package cliproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/api"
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

// servingOn starts an API server on a free loopback port and returns it with its address.
func servingOn(t *testing.T) (*api.Server, *config.Config, string) {
	t.Helper()
	ln, errListen := net.Listen("tcp", "127.0.0.1:0")
	if errListen != nil {
		t.Fatal(errListen)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	cfg := &config.Config{Host: "127.0.0.1", Port: port, AuthDir: t.TempDir()}
	server := api.NewServer(cfg, nil, nil, "")
	go func() { _ = server.Start() }()
	address := fmt.Sprintf("127.0.0.1:%d", port)
	for i := 0; ; i++ {
		conn, errDial := net.Dial("tcp", address)
		if errDial == nil {
			_ = conn.Close()
			break
		}
		if i == 100 {
			t.Fatalf("the server never listened: %v", errDial)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Cleanup(func() { _ = server.Stop(t.Context()) })
	return server, cfg, address
}

// The review of round 15's F6: a router draining its refreshes before a planned stop kept its port
// up to 31 s, and a server started meanwhile moved its router to another port. It now lets go of
// its port at once, the connections open kept.
func TestDevyreAPlannedStopLetsGoOfItsPortAtOnce(t *testing.T) {
	planned, wait := stopIsPlanned, drainWait
	stopIsPlanned = func() bool { return true }
	drainWait = func() time.Duration { return coreauth.PlannedRefreshDrainWait }
	t.Cleanup(func() { stopIsPlanned, drainWait = planned, wait })
	server, cfg, address := servingOn(t)
	// A connection open before is kept: a request on it goes on.
	dials := 0
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials++
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}}
	defer client.CloseIdleConnections()
	ask := func() error {
		response, err := client.Get("http://" + address + "/")
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, response.Body)
		return response.Body.Close()
	}
	if err := ask(); err != nil {
		t.Fatal(err)
	}
	service := &Service{cfg: cfg, server: server, coreManager: coreauth.NewManager(nil, nil, nil)}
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
	if conn, err := net.Dial("tcp", address); err == nil {
		_ = conn.Close()
		t.Fatal("the port still takes connections during the planned stop's drain")
	}
	if err := ask(); err != nil || dials != 1 {
		t.Fatalf("a request on the connection open before: %v (%d dials), want it answered on that one", err, dials)
	}
}

// Any other stop keeps its port until the server's stop, as before.
func TestDevyreAnUnplannedStopKeepsItsPortUntilTheServersStop(t *testing.T) {
	planned := stopIsPlanned
	stopIsPlanned = func() bool { return false }
	t.Cleanup(func() { stopIsPlanned = planned })
	server, cfg, address := servingOn(t)
	service := &Service{cfg: cfg, server: server, coreManager: coreauth.NewManager(nil, nil, nil)}
	service.devyreSettleCredentials()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatalf("an unplanned stop let go of the port before the server's stop: %v", err)
	}
	_ = conn.Close()
}

// The shutdown's context outlasts a planned stop's drain, so the steps after it (the websocket
// gateway, pprof, the plugins) do not run on a context already ended after a full drain.
func TestDevyreAPlannedStopsShutdownOutlastsItsDrain(t *testing.T) {
	planned := stopIsPlanned
	t.Cleanup(func() { stopIsPlanned = planned })
	stopIsPlanned = func() bool { return false }
	if got := shutdownTimeout(); got != 30*time.Second {
		t.Fatalf("an unplanned stop's shutdown = %s, want 30 s", got)
	}
	stopIsPlanned = func() bool { return true }
	if got := shutdownTimeout(); got < coreauth.PlannedRefreshDrainWait+30*time.Second {
		t.Fatalf("a planned stop's shutdown = %s, want its drain (%s) and 30 s more", got, coreauth.PlannedRefreshDrainWait)
	}
}
