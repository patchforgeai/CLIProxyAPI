package executor

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// devyreDeadlineConn is a client's end of a real websocket, and a way to have the server's end do
// something.
func devyreDeadlineConn(t *testing.T) (*websocket.Conn, func(func(*websocket.Conn))) {
	t.Helper()
	acts := make(chan func(*websocket.Conn))
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, errUpgrade := upgrader.Upgrade(w, r, nil)
		if errUpgrade != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		for act := range acts {
			act(conn)
		}
	}))
	conn, _, errDial := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if errDial != nil {
		t.Fatal(errDial)
	}
	t.Cleanup(func() {
		close(acts)
		_ = conn.Close()
		server.Close()
	})
	return conn, func(act func(*websocket.Conn)) { acts <- act }
}

func devyreSay(text string) func(*websocket.Conn) {
	return func(conn *websocket.Conn) { _ = conn.WriteMessage(websocket.TextMessage, []byte(text)) }
}

func devyrePing(conn *websocket.Conn) {
	_ = conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(time.Second))
}

// A response that thinks past the reader's wait keeps its socket while OpenAI's pings go on; a
// socket between turns does not outlive the wait for a ping.
func TestDevyreAPingKeepsTheSocketOfARunningResponseAlone(t *testing.T) {
	for _, running := range []bool{true, false} {
		conn, server := devyreDeadlineConn(t)
		sess := &codexWebsocketSession{sessionID: "s"}
		sess.configureConn(conn)
		sess.devyreObserveUpstream(conn, "response.created", []byte(`{"response":{"id":"r1"}}`))
		if !running {
			sess.devyreObserveUpstream(conn, "response.completed", []byte(`{"response":{"id":"r1"}}`))
		}
		// What is left of the reader's wait: not enough for the frame, enough for the ping.
		_ = conn.UnderlyingConn().SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		read := make(chan error, 1)
		go func() {
			_, _, errRead := conn.ReadMessage()
			read <- errRead
		}()
		server(devyrePing)
		time.Sleep(700 * time.Millisecond)
		server(devyreSay("late"))
		if errRead := <-read; (errRead == nil) != running {
			t.Errorf("running=%v: read = %v", running, errRead)
		}
	}
}

// A request on a socket reused after a pause has the whole wait for its first event, not what the
// pause left of the last turn's.
func TestDevyreAReusedSocketWaitsAnew(t *testing.T) {
	conn, server := devyreDeadlineConn(t)
	sess := &codexWebsocketSession{sessionID: "s"}
	sess.configureConn(conn)
	_ = conn.UnderlyingConn().SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	read := make(chan error, 1)
	go func() {
		_, _, errRead := conn.ReadMessage()
		read <- errRead
	}()
	if ch := sess.activate(conn); ch == nil {
		t.Fatal("the session took no request")
	}
	time.Sleep(700 * time.Millisecond)
	server(devyreSay("first event"))
	if errRead := <-read; errRead != nil {
		t.Fatalf("read = %v, want the late first event", errRead)
	}
}
