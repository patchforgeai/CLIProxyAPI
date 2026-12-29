package executor

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// Claude Code on a custom provider whose stream closes early is told so, as an error of the request
// alone; one that names its finish_reason and leaves [DONE] out has ended its turn.
func TestDevyreATruncatedStreamIsToldToClaudeCode(t *testing.T) {
	const text = `data: {"id":"c1","choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"},"finish_reason":null}]}` + "\n\n"
	const finish = `data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}` + "\n\n"
	for _, test := range []struct {
		name, body string
		truncated  bool
	}{
		{"closed mid-answer", text, true},
		{"finish_reason and no [DONE]", text + finish, false},
		{"whole", text + finish + "data: [DONE]\n\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			payload := []byte(`{"model":"m","max_tokens":10,"stream":true,"messages":[{"role":"user","content":"hi"}]}`)
			result, errStream := NewOpenAICompatExecutor("openai-compatibility", &config.Config{}).ExecuteStream(context.Background(),
				&cliproxyauth.Auth{Attributes: map[string]string{"base_url": server.URL + "/v1", "api_key": "test"}},
				cliproxyexecutor.Request{Model: "m", Payload: payload},
				cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatClaude, OriginalRequest: payload, Stream: true})
			if errStream != nil {
				t.Fatal(errStream)
			}
			var out strings.Builder
			var errLast error
			for chunk := range result.Chunks {
				out.Write(chunk.Payload)
				if chunk.Err != nil {
					errLast = chunk.Err
				}
			}
			if ended := strings.Contains(out.String(), "message_stop"); ended == test.truncated {
				t.Errorf("message_stop sent = %v:\n%s", ended, out.String())
			}
			if (errLast != nil) != test.truncated {
				t.Fatalf("error = %v, want one only for a truncated stream", errLast)
			}
			if test.truncated {
				var scoped interface{ IsRequestScoped() bool }
				if !errors.As(errLast, &scoped) || !scoped.IsRequestScoped() {
					t.Errorf("%T holds the provider's key", errLast)
				}
				var status interface{ StatusCode() int }
				if !errors.As(errLast, &status) || status.StatusCode() != http.StatusBadGateway {
					t.Errorf("%T has no 502", errLast)
				}
			}
		})
	}
}
