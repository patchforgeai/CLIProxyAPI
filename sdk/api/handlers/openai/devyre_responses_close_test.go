package openai

import (
	"errors"
	"net/http"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
)

// The close frame of a failure the client is not shown: its status and its error's code or type,
// nothing of its message or an address (devyre_responses_close.go).
func TestSilentUpstreamCloseSaysTheUpstreamFailedAndNothingElse(t *testing.T) {
	tests := []struct {
		name   string
		err    *interfaces.ErrorMessage
		code   int
		reason string
	}{
		{
			name:   "capacity",
			err:    &interfaces.ErrorMessage{StatusCode: http.StatusTooManyRequests, Error: errors.New(`{"error":{"type":"rate_limit_error","code":"turn_rate_limit_exceeded","message":"Codex is at capacity"}}`)},
			code:   websocket.CloseTryAgainLater,
			reason: "upstream 429 turn_rate_limit_exceeded",
		},
		{
			name:   "credential",
			err:    &interfaces.ErrorMessage{StatusCode: http.StatusUnauthorized, Error: errors.New(`{"error":{"type":"authentication_error","message":"Invalid token sk-made-up"}}`)},
			code:   websocket.CloseInternalServerErr,
			reason: "upstream 401 authentication_error",
		},
		{
			name:   "transport",
			err:    &interfaces.ErrorMessage{Error: errors.New("read tcp 198.18.0.1:53030->145.223.58.12:6281: i/o timeout")},
			code:   websocket.CloseInternalServerErr,
			reason: "upstream error",
		},
		{name: "nothing", err: nil, code: websocket.CloseInternalServerErr, reason: "upstream error"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, reason := silentUpstreamClose(tc.err)
			if code != tc.code || reason != tc.reason {
				t.Fatalf("silentUpstreamClose = %d %q, want %d %q", code, reason, tc.code, tc.reason)
			}
		})
	}
}
