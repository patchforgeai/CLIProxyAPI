package openai

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
	"github.com/tidwall/gjson"
)

const devyreLongHold = 61 * time.Hour

// The exact body, its clock given: what Codex 0.180.0 reads as a used-up plan, beside all it had.
func TestDevyreUsageLimitBody(t *testing.T) {
	const cooldown = `{"error":{"code":"model_cooldown","message":"All credentials for model gpt-x are cooling down via provider codex","model":"gpt-x","provider":"codex","reset_seconds":219600,"reset_time":"61h0m0s"}}`
	now := time.Unix(1_798_000_000, 0)

	got, ok := usageLimitBody(cooldown, devyreLongHold, now)
	const want = `{"error":{"code":"model_cooldown","message":"All credentials for model gpt-x are cooling down via provider codex","model":"gpt-x","provider":"codex","reset_seconds":219600,"reset_time":"61h0m0s","type":"usage_limit_reached","resets_at":1798219600}}`
	if !ok || got != want {
		t.Fatalf("usageLimitBody = %t\n%s\nwant\n%s", ok, got, want)
	}
	// Never before the hold ends.
	if got, _ = usageLimitBody(cooldown, devyreLongHold+time.Millisecond, now); gjson.Get(got, "error.resets_at").Int() != 1_798_219_601 {
		t.Fatalf("resets_at is before the hold's end: %s", got)
	}
	for _, tc := range []struct {
		name string
		body string
		hold time.Duration
	}{
		{name: "the longest hold a client waits out", body: cooldown, hold: longestWaitedHold},
		{name: "another error", body: `{"error":{"code":"rate_limit_exceeded","message":"slow down"}}`, hold: devyreLongHold},
		{name: "no JSON", body: "usage limit reached", hold: devyreLongHold},
	} {
		if got, ok = usageLimitBody(tc.body, tc.hold, now); ok {
			t.Fatalf("%s was made a usage limit: %s", tc.name, got)
		}
	}
	if _, ok = usageLimitBody(cooldown, longestWaitedHold+time.Second, now); !ok {
		t.Fatal("a hold past the longest one a client waits out stayed retryable")
	}
}

// devyreLimitServer serves the Responses routes over one credential, which hold puts at its limit.
type devyreLimitServer struct {
	url      string
	model    string
	manager  *coreauth.Manager
	executor *websocketPinnedFailoverExecutor
	auth     *coreauth.Auth
}

func newDevyreLimitServer(t *testing.T, model string) *devyreLimitServer {
	t.Helper()
	gin.SetMode(gin.TestMode)
	executor := &websocketPinnedFailoverExecutor{}
	manager := coreauth.NewManager(nil, nil, nil)
	manager.RegisterExecutor(executor)
	auth := &coreauth.Auth{
		ID:         "auth-" + model,
		Provider:   executor.Identifier(),
		Status:     coreauth.StatusActive,
		Attributes: map[string]string{"websockets": "true"},
	}
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatalf("Register auth: %v", err)
	}
	registry.GetGlobalRegistry().RegisterClient(auth.ID, auth.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })

	h := NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager))
	router := gin.New()
	router.POST("/v1/responses", h.Responses)
	router.POST("/v1/responses/compact", h.Compact)
	router.GET("/v1/responses", h.ResponsesWebsocket)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return &devyreLimitServer{url: server.URL, model: model, manager: manager, executor: executor, auth: auth}
}

func (s *devyreLimitServer) hold(t *testing.T, lasts time.Duration) (ends time.Time) {
	t.Helper()
	auth, ok := s.manager.GetByID(s.auth.ID)
	if !ok {
		t.Fatal("the credential is gone")
	}
	ends = time.Now().Add(lasts)
	auth.Quota = coreauth.QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: ends}
	if _, err := s.manager.Update(context.Background(), auth); err != nil {
		t.Fatalf("Update auth: %v", err)
	}
	return ends
}

func (s *devyreLimitServer) dial(t *testing.T) *websocket.Conn {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(s.url, "http")+"/v1/responses", nil)
	if err != nil {
		t.Fatalf("dial websocket: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func (s *devyreLimitServer) ask(t *testing.T, conn *websocket.Conn) ([]byte, error) {
	t.Helper()
	request := fmt.Sprintf(`{"type":"response.create","model":%q,"input":[{"type":"message","id":"msg-1"}]}`, s.model)
	if err := conn.WriteMessage(websocket.TextMessage, []byte(request)); err != nil {
		t.Fatalf("write websocket message: %v", err)
	}
	_, payload, err := conn.ReadMessage()
	return payload, err
}

// checkUsageLimit checks a refusal's error, answered since asked, for a hold ending at ends.
func checkUsageLimit(t *testing.T, payload []byte, model string, ends, asked time.Time) {
	t.Helper()
	refusal := gjson.GetBytes(payload, "error")
	if refusal.Get("type").String() != "usage_limit_reached" || refusal.Get("code").String() != "model_cooldown" ||
		!strings.HasPrefix(refusal.Get("message").String(), "All credentials for model "+model+" are cooling down") {
		t.Fatalf("refusal is not the usage limit: %s", payload)
	}
	// Never before the hold's end, and later than it by no more than the request took.
	resets := refusal.Get("resets_at").Int()
	if latest := ends.Add(time.Since(asked)).Unix() + 1; resets < ends.Unix() || resets > latest {
		t.Fatalf("resets_at = %d, want %d to %d", resets, ends.Unix(), latest)
	}
	if left := refusal.Get("reset_seconds").Int(); left <= 0 || left > int64(devyreLongHold/time.Second) {
		t.Fatalf("reset_seconds = %d", left)
	}
}

func checkCooldownAsItWas(t *testing.T, payload []byte) {
	t.Helper()
	refusal := gjson.GetBytes(payload, "error")
	if refusal.Get("code").String() != "model_cooldown" || refusal.Get("type").Exists() || refusal.Get("resets_at").Exists() {
		t.Fatalf("a short hold's refusal changed: %s", payload)
	}
}

func TestDevyreUsageLimitOverHTTP(t *testing.T) {
	for _, tc := range []struct{ name, path, body string }{
		{name: "streaming", path: "/v1/responses", body: `{"model":%q,"input":"hi","stream":true}`},
		{name: "whole", path: "/v1/responses", body: `{"model":%q,"input":"hi"}`},
		{name: "compaction", path: "/v1/responses/compact", body: `{"model":%q,"input":"hi"}`},
	} {
		for _, long := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s long=%t", tc.name, long), func(t *testing.T) {
				server := newDevyreLimitServer(t, fmt.Sprintf("devyre-limit-http-%s-%t", tc.name, long))
				lasts := devyreLongHold
				if !long {
					lasts = 90 * time.Second
				}
				ends, asked := server.hold(t, lasts), time.Now()
				response, err := http.Post(server.url+tc.path, "application/json", strings.NewReader(fmt.Sprintf(tc.body, server.model)))
				if err != nil {
					t.Fatalf("post: %v", err)
				}
				defer func() { _ = response.Body.Close() }()
				payload, err := io.ReadAll(response.Body)
				if err != nil {
					t.Fatalf("read: %v", err)
				}
				if response.StatusCode != http.StatusTooManyRequests {
					t.Fatalf("status = %d: %s", response.StatusCode, payload)
				}
				if got, want := response.Header.Get("Retry-After"), strconv.FormatInt(gjson.GetBytes(payload, "error.reset_seconds").Int(), 10); got != want {
					t.Fatalf("Retry-After = %q, want %q", got, want)
				}
				if long {
					checkUsageLimit(t, payload, server.model, ends, asked)
				} else {
					checkCooldownAsItWas(t, payload)
				}
			})
		}
	}
}

func TestDevyreUsageLimitOverTheWebsocket(t *testing.T) {
	// The first request of a socket: the limit is said at once, so the client never reconnects.
	server := newDevyreLimitServer(t, "devyre-limit-ws-long")
	ends, asked := server.hold(t, devyreLongHold), time.Now()
	payload, err := server.ask(t, server.dial(t))
	if err != nil {
		t.Fatalf("a long hold closed the socket unsaid: %v", err)
	}
	if gjson.GetBytes(payload, "type").String() != wsEventTypeError || gjson.GetBytes(payload, "status").Int() != http.StatusTooManyRequests {
		t.Fatalf("not an error event of status 429: %s", payload)
	}
	checkUsageLimit(t, payload, server.model, ends, asked)

	server = newDevyreLimitServer(t, "devyre-limit-ws-short")
	server.hold(t, 90*time.Second)
	payload, err = server.ask(t, server.dial(t))
	checkSilentCooldownClose(t, payload, err)
}

// A request pinned to the credential its socket runs on is refused for that credential alone:
// another may serve the client once it reconnects, so the socket still closes as it did.
func TestDevyreUsageLimitIsNotSaidOfOnePinnedCredential(t *testing.T) {
	server := newDevyreLimitServer(t, "devyre-limit-ws-pinned")
	conn := server.dial(t)
	if payload, err := server.ask(t, conn); err != nil || gjson.GetBytes(payload, "type").String() != wsEventTypeCompleted {
		t.Fatalf("first response = %s, err=%v", payload, err)
	}
	ends := server.hold(t, devyreLongHold)
	payload, err := server.ask(t, conn)
	checkSilentCooldownClose(t, payload, err)
	if calls := len(server.executor.AuthIDs()); calls != 1 {
		t.Fatalf("the held credential was asked %d times, want once before its hold", calls)
	}
	// Reconnected, pinned to nothing, the client is told.
	asked := time.Now()
	if payload, err = server.ask(t, server.dial(t)); err != nil {
		t.Fatalf("the limit was not said after the reconnect: %v", err)
	}
	checkUsageLimit(t, payload, server.model, ends, asked)
}

func checkSilentCooldownClose(t *testing.T, payload []byte, err error) {
	t.Helper()
	var closed *websocket.CloseError
	if !errors.As(err, &closed) || closed.Code != websocket.CloseTryAgainLater || closed.Text != "upstream 429 model_cooldown" {
		t.Fatalf("payload = %s, err = %v, want the silent close", payload, err)
	}
}
