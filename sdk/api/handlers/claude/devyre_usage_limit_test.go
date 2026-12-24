package claude

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// devyreHeldExecutor serves nothing: every request here is refused before it is picked.
type devyreHeldExecutor struct{ coreauth.ProviderExecutor }

func (devyreHeldExecutor) Identifier() string { return "claude" }

func (devyreHeldExecutor) Execute(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	panic("a held credential was asked")
}

// Every credential held for long: the refusal Codex gets as usage_limit_reached
// (sdk/api/handlers/openai/devyre_usage_limit.go) stays in Claude's form the rate_limit_error Claude
// Code reads, to the byte.
func TestDevyreALongLimitStaysClaudesRateLimit(t *testing.T) {
	const model = "claude-devyre-long-limit"
	const want = `{"type":"error","error":{"type":"rate_limit_error","message":"All credentials for model ` + model + ` are cooling down via provider claude"}}`
	gin.SetMode(gin.TestMode)
	manager := coreauth.NewManager(nil, nil, nil)
	manager.RegisterExecutor(devyreHeldExecutor{})
	auth := &coreauth.Auth{
		ID:       "auth-" + model,
		Provider: "claude",
		Status:   coreauth.StatusActive,
		Quota:    coreauth.QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: time.Now().Add(61 * time.Hour)},
	}
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatalf("Register auth: %v", err)
	}
	registry.GetGlobalRegistry().RegisterClient(auth.ID, auth.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
	router := gin.New()
	router.POST("/v1/messages", NewClaudeCodeAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager)).ClaudeMessages)
	server := httptest.NewServer(router)
	defer server.Close()

	for _, stream := range []string{"false", "true"} {
		response, err := http.Post(server.URL+"/v1/messages", "application/json", strings.NewReader(`{"model":"`+model+`","max_tokens":16,"stream":`+stream+`,"messages":[{"role":"user","content":"hi"}]}`))
		if err != nil {
			t.Fatalf("post: %v", err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if response.StatusCode != http.StatusTooManyRequests || string(body) != want {
			t.Fatalf("stream %s: %d %s\nwant 429 %s", stream, response.StatusCode, body, want)
		}
	}
}
