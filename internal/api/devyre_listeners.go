package api

import (
	"errors"
	"net"

	log "github.com/sirupsen/logrus"
)

// DevyreCloseListeners stops the server taking connections, and keeps those open and the requests
// on them going: before a planned stop's drain of its refreshes (Anvil's sdk/cliproxy
// devyre_settle.go), which may last up to their own limit, the port is let go at once, so a server
// started meanwhile takes the port it had rather than moving to another. Stop closes the rest.
func (s *Server) DevyreCloseListeners() {
	s.listenerMu.Lock()
	muxHTTP := s.muxHTTPListener
	s.muxHTTPListener = nil
	muxBase := s.muxBaseListener
	s.muxBaseListener = nil
	s.listenerMu.Unlock()
	if muxHTTP != nil {
		_ = muxHTTP.Close()
	}
	if muxBase != nil {
		if errClose := muxBase.Close(); errClose != nil && !errors.Is(errClose, net.ErrClosed) {
			log.Debugf("failed to close the listener before the drain: %v", errClose)
		}
	}
}
