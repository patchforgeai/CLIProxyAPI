package executor

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/codexaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
	"github.com/tidwall/gjson"
)

// Use a model already in the embedded plan with only fixed efforts. This
// reproduces a catalog catching up to a model after its release, as happened
// with GPT-6.3 Astra. Exercise actual account selection, not just the applier.
func TestDevyreCodexPersistentTurns(t *testing.T) {
	const model = "gpt-5.5"
	for _, ws := range []bool{false, true} {
		t.Run(fmt.Sprintf("websocket=%t", ws), func(t *testing.T) {
			captured := make(chan []byte, 2)
			const done = `{"type":"response.completed","response":{"id":"resp_test","status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}`
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if ws {
					upgrader := websocket.Upgrader{}
					c, err := upgrader.Upgrade(w, r, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer c.Close()
					_, body, err := c.ReadMessage()
					if err != nil {
						t.Error(err)
						return
					}
					captured <- body
					if err := c.WriteMessage(websocket.TextMessage, []byte(done)); err != nil {
						t.Error(err)
					}
					return
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				captured <- body
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "data: %s\n\n", done)
			}))
			defer server.Close()
			cfg := &config.Config{Codex: config.CodexConfig{DisableCodexCloaking: true}}
			manager := auth.NewManager(nil, nil, nil)
			manager.SetConfig(cfg)
			if ws {
				manager.RegisterExecutor(NewCodexWebsocketsExecutor(cfg))
			} else {
				manager.RegisterExecutor(NewCodexExecutor(cfg))
			}
			account := &auth.Auth{ID: "account-persistent", Provider: "codex", Attributes: map[string]string{"plan_type": "pro", "base_url": server.URL}, Metadata: map[string]any{"access_token": "fixture"}}
			ctx := t.Context()
			if _, err := manager.Register(ctx, account); err != nil {
				t.Fatal(err)
			}
			learned := codexaccountmodels.Learned{ClientVersion: "0.177.3", Entries: []map[string]any{{
				"slug": model, "supports_reasoning_effort_updates": true,
				"supported_reasoning_levels": []any{map[string]any{"effort": "max"}, map[string]any{"effort": "persistent"}},
			}}}
			store := codexaccountmodels.Default()
			store.Set(account.ID, learned)
			reg := registry.GetGlobalRegistry()
			reg.RegisterClient(account.ID, "codex", codexaccountmodels.ModelInfos(learned))
			t.Cleanup(func() { reg.UnregisterClient(account.ID); store.Retain(nil) })
			manager.RefreshSchedulerEntry(account.ID)
			const message = `{"type":"message","role":"user","content":[{"type":"input_text","text":"continue"}]}`
			const update = `{"type":"configuration_update","reasoning":{"effort":"disabled"}}`
			for i, input := range []string{message, message + "," + update + "," + message} {
				payload := []byte(fmt.Sprintf(`{"model":"%s","reasoning":{"effort":"disabled","context":"all_turns"},"input":[%s],"stream":true}`, model, input))
				result, err := manager.ExecuteStream(ctx, []string{"codex"}, executor.Request{Model: model, Payload: payload}, executor.Options{SourceFormat: translator.FormatOpenAIResponse, ResponseFormat: translator.FormatCodex, Stream: true})
				if err != nil {
					t.Fatal(err)
				}
				for chunk := range result.Chunks {
					if chunk.Err != nil {
						t.Fatal(chunk.Err)
					}
				}
				select {
				case body := <-captured:
					if gjson.GetBytes(body, "reasoning.effort").String() != "disabled" || gjson.GetBytes(body, "reasoning.context").String() != "all_turns" {
						t.Fatalf("turn %d: reasoning = %s", i, gjson.GetBytes(body, "reasoning"))
					}
					if i == 1 && gjson.GetBytes(body, `input.#(type=="configuration_update").reasoning.effort`).String() != "disabled" {
						t.Fatalf("lost update: %s", body)
					}
				default:
					t.Fatal("no upstream request")
				}
			}
		})
	}
}
