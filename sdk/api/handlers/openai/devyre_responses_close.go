package openai

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/tidwall/gjson"
)

// devyre: an upstream failure the client is not shown as an error event (a credential, quota or
// transport failure, which the client meets by reconnecting) ends the client's socket with a close
// frame that says so, never a bare TCP close: Codex reported such a close as "Connection reset
// without closing handshake", retried five times and fell back to HTTPS (2026-12-03, a 429 "Codex
// is at capacity" closed this way). The frame names the upstream's status and its error code or
// type alone, never a message, an address or a credential, so it carries no proxy-internal detail.

// upstreamCloseWord is an error code or type as upstreams name them: one word of lower-case
// letters, digits and underscores.
var upstreamCloseWord = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// silentUpstreamClose is the close frame's code and reason for errMsg: 1013 (try again later) for
// a 429 or a 503, 1011 (internal error) for anything else.
func silentUpstreamClose(errMsg *interfaces.ErrorMessage) (int, string) {
	status := responsesWebsocketErrorStatus(errMsg)
	code := websocket.CloseInternalServerErr
	if status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
		code = websocket.CloseTryAgainLater
	}
	reason := "upstream error"
	if status > 0 {
		reason = "upstream " + strconv.Itoa(status)
	}
	if kind := upstreamErrorKind(errMsg); kind != "" {
		reason += " " + kind
	}
	return code, truncateWebsocketCloseReason(reason, wsCloseReasonMaxBytes)
}

// upstreamErrorKind is the error code, else its type, of an upstream's JSON error body; empty for
// another body or a word of another shape.
func upstreamErrorKind(errMsg *interfaces.ErrorMessage) string {
	if errMsg == nil || errMsg.Error == nil {
		return ""
	}
	text := errMsg.Error.Error()
	if !gjson.Valid(text) {
		return ""
	}
	for _, path := range []string{"error.code", "error.type", "code", "type"} {
		word := strings.TrimSpace(gjson.Get(text, path).String())
		if upstreamCloseWord.MatchString(word) {
			return word
		}
	}
	return ""
}

// closeForSilentUpstreamError ends the socket for errMsg with its close frame
// (`silentUpstreamClose`). If a data write holds the writer, the connection is closed at once so
// the blocked writer and the session can end, as closeForUpstreamError does.
func (w *responsesWebsocketWriter) closeForSilentUpstreamError(errMsg *interfaces.ErrorMessage) (bool, error) {
	if w == nil || w.conn == nil {
		return false, nil
	}
	if !w.closing.CompareAndSwap(false, true) {
		return false, nil
	}
	if !w.writeMu.TryLock() {
		return true, w.conn.Close()
	}
	defer w.writeMu.Unlock()
	code, reason := silentUpstreamClose(errMsg)
	errWrite := w.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second))
	errClose := w.conn.Close()
	if errWrite != nil {
		return true, errWrite
	}
	return true, errClose
}

// isUpstreamCapacityError reports a 429 that is the service or the model at capacity ("Codex is at
// capacity, please try again later"), never an account's usage limit: no other credential and no
// reconnect serves the request for now, so the client is told as the upstream said it.
func isUpstreamCapacityError(errMsg *interfaces.ErrorMessage) bool {
	if errMsg == nil || errMsg.Error == nil || responsesWebsocketErrorStatus(errMsg) != http.StatusTooManyRequests {
		return false
	}
	text := errMsg.Error.Error()
	if gjson.Valid(text) {
		for _, path := range []string{"error.type", "type", "error.code", "code"} {
			if strings.EqualFold(strings.TrimSpace(gjson.Get(text, path).String()), "usage_limit_reached") {
				return false
			}
		}
		for _, path := range []string{"error.message", "message"} {
			if strings.Contains(strings.ToLower(gjson.Get(text, path).String()), "at capacity") {
				return true
			}
		}
		return false
	}
	return strings.Contains(strings.ToLower(text), "at capacity")
}
