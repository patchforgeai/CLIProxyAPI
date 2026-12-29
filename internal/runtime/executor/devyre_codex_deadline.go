package executor

import (
	"time"

	"github.com/gorilla/websocket"
)

// The reader of a Codex socket gives up after codexResponsesWebsocketIdleTimeout without a data
// frame. That took two sockets for dead that were not (upstream's 46c3467a2, issue #8514):
//
//   - one whose response thinks for longer than that without a word, while OpenAI's pings go on;
//   - one reused after a pause, whose deadline still counted from the last turn's end, so a request
//     sent late in it was cut off before its first event.
//
// A ping during a running response and the start of a request now each begin the wait anew. A socket
// between turns still closes after it.

// extendCodexWebsocketReadDeadline begins the wait for conn's next frame anew. It sets the deadline
// on the connection beneath: unlike the websocket's own methods, that may be done while another
// goroutine reads.
func extendCodexWebsocketReadDeadline(conn *websocket.Conn) {
	if conn == nil {
		return
	}
	if underlying := conn.UnderlyingConn(); underlying != nil {
		_ = underlying.SetReadDeadline(time.Now().Add(codexResponsesWebsocketIdleTimeout))
	}
}

// devyreResponseIsRunning reports whether a response created on conn has not ended.
func (s *codexWebsocketSession) devyreResponseIsRunning(conn *websocket.Conn) bool {
	if s == nil || conn == nil {
		return false
	}
	s.devyre.mu.Lock()
	defer s.devyre.mu.Unlock()
	return s.devyre.conn == conn && s.devyre.running != ""
}

// devyreHeardFrom notes a ping or a pong read from conn.
func (s *codexWebsocketSession) devyreHeardFrom(conn *websocket.Conn) {
	if s.devyreResponseIsRunning(conn) {
		extendCodexWebsocketReadDeadline(conn)
	}
}
