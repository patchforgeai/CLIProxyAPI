package cliproxy

import (
	"errors"
	"fmt"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/authdir"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// authDirHoldWait is how long a starting router waits for another that holds its auth folder:
// one still exiting gets that long (Anvil's supervisor kills one after 3 s), and one draining
// its refreshes before a planned stop until the end it says (authdir.Holder.DrainingUntil). Tests
// shorten it.
var authDirHoldWait = 15 * time.Second

// acquireAuthDir holds an auth folder (tests stand in for it).
var acquireAuthDir = authdir.Acquire

// stopIsPlanned and drainWait read the stop to come (coreauth's; stand-ins in tests, as it is the
// process's).
var (
	stopIsPlanned = coreauth.StopIsPlanned
	drainWait     = coreauth.DrainWait
)

// shutdownTimeout bounds the service's shutdown: a planned stop's drain of its refreshes and the
// steps after it (the websocket gateway, pprof, the plugins), which would otherwise run on a
// context already ended after a full drain.
func shutdownTimeout() time.Duration {
	if stopIsPlanned() {
		return 30*time.Second + coreauth.PlannedRefreshDrainWait
	}
	return 30 * time.Second
}

// devyreSettleCredentials makes sure, as the service stops, that what the refreshes got reaches
// the token files (devyre/README.md, "No refresh is lost"): right after the refresh loop stops,
// before the API server's stop, it waits a bounded while for the refreshes in flight
// (coreauth.DrainWait: their own limit before a planned stop, 2 s before any other), then tries
// every save that has not landed once more. A restart would otherwise load refresh tokens already
// spent.
//
// Before a planned stop it first lets go of its port (the connections open kept, the requests on
// them going on), so a server started meanwhile takes the port it had rather than moving to
// another; and where refreshes are in flight, the lock file says until when it waits for them
// (which a router started meanwhile waits for, and its supervisor leaves it to), taken back once
// they ended. With none in flight it says nothing: what is left of its stop is then waited for no
// longer than any other's, and a router that hangs there is ended as before (round 15 of Anvil's
// convenience audit, the review of A/B's F6).
func (s *Service) devyreSettleCredentials() {
	if s == nil || s.coreManager == nil {
		return
	}
	wait := drainWait()
	planned := stopIsPlanned()
	if planned && s.server != nil {
		s.server.DevyreCloseListeners()
	}
	said := planned && s.devyreAuthDir != nil && s.coreManager.RefreshesInFlight() > 0
	if said {
		s.devyreAuthDir.Draining(time.Now().Add(wait))
	}
	s.coreManager.DrainRefreshes(wait)
	if said {
		s.devyreAuthDir.Drained()
	}
	s.coreManager.FlushPendingSaves()
}

// devyreFlushCredentials, once the API server stopped, tries once more what a request's refresh
// left unsaved since devyreSettleCredentials; with nothing pending it does nothing.
func (s *Service) devyreFlushCredentials() {
	if s == nil || s.coreManager == nil {
		return
	}
	s.coreManager.FlushPendingSaves()
}

// devyreHoldAuthDir holds the auth folder while the service runs, so a second router (an old one
// still exiting) never refreshes its credentials beside this one: both would spend the same
// single-use refresh tokens. It waits authDirHoldWait for one that holds it, then fails the start
// (the process exits with an error, so its supervisor sees a failure). Where the folder's
// filesystem takes no lock, it says so and runs without one, as before there was any.
func (s *Service) devyreHoldAuthDir() error {
	if s == nil || s.cfg == nil || s.cfg.AuthDir == "" {
		return nil
	}
	started := time.Now()
	lock, err := acquireAuthDir(s.cfg.AuthDir, authDirHoldWait)
	if errors.Is(err, authdir.ErrUnsupported) {
		log.Warnf("running without a hold on the auth folder: %v; a second router on it could refresh beside this one", err)
		// Listed too (`auth_folder_unlocked`), for the person to see where the accounts are.
		authdir.SetUnheld(true)
		return nil
	}
	if err != nil {
		return fmt.Errorf("cliproxy: %w", err)
	}
	if waited := time.Since(started); waited > time.Second {
		log.Infof("auth folder held after waiting %s for the router that held it", waited.Round(100*time.Millisecond))
	}
	s.devyreAuthDir = lock
	return nil
}

func (s *Service) devyreReleaseAuthDir() {
	if s == nil || s.devyreAuthDir == nil {
		return
	}
	if err := s.devyreAuthDir.Release(); err != nil {
		log.Warnf("could not let go of the auth folder: %v", err)
	}
	s.devyreAuthDir = nil
}
