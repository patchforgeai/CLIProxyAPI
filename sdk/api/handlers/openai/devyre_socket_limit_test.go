package openai

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	runtimeexecutor "github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/tidwall/gjson"
)

// devyreAccount is one ChatGPT account behind the real Codex executor's websocket: it serves until
// its usage limit is reached, then refuses each request as OpenAI does.
type devyreAccount struct {
	id       string
	resetsAt int64
	limited  atomic.Bool
	asked    atomic.Int32
}

func (a *devyreAccount) limit() string {
	return fmt.Sprintf(`{"type":"usage_limit_reached","message":"The usage limit has been reached","plan_type":"plus","resets_at":%d}`, a.resetsAt)
}

func (a *devyreAccount) serve(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upstream upgrade: %v", err)
			return
		}
		defer func() { _ = conn.Close() }()
		for {
			if _, _, err = conn.ReadMessage(); err != nil {
				return
			}
			asked := a.asked.Add(1)
			answer := fmt.Sprintf(`{"type":"response.completed","response":{"id":"%s-%d","output":[]}}`, a.id, asked)
			if a.limited.Load() {
				answer = `{"type":"error","status":429,"error":` + a.limit() + `}`
			}
			if err = conn.WriteMessage(websocket.TextMessage, []byte(answer)); err != nil {
				return
			}
		}
	}
}

// devyreAccounts is the real handler and auth manager over accounts, the first asked first.
type devyreAccounts struct {
	t       *testing.T
	url     string
	model   string
	manager *coreauth.Manager
}

func newDevyreAccounts(t *testing.T, steering bool, accounts ...*devyreAccount) *devyreAccounts {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{}
	cfg.Codex.ResponseSteering = steering
	cfg.CodexResponseSteering = steering
	order := make([]string, 0, len(accounts))
	s := &devyreAccounts{t: t, model: strings.ToLower(strings.NewReplacer("/", "-", "_", "-").Replace(t.Name()))}
	for _, account := range accounts {
		account.id = s.model + "-" + account.id
		order = append(order, account.id)
	}
	s.manager = coreauth.NewManager(nil, &orderedWebsocketSelector{order: order}, nil)
	s.manager.SetConfig(cfg)
	s.manager.RegisterExecutor(runtimeexecutor.NewCodexAutoExecutor(cfg))
	for _, account := range accounts {
		account.resetsAt = time.Now().Add(61 * time.Hour).Unix()
		upstream := httptest.NewServer(account.serve(t))
		t.Cleanup(upstream.Close)
		auth := &coreauth.Auth{ID: account.id, Provider: "codex", Status: coreauth.StatusActive, Attributes: map[string]string{"api_key": "test-key", "base_url": upstream.URL, "websockets": "true"}}
		if _, err := s.manager.Register(context.Background(), auth); err != nil {
			t.Fatal(err)
		}
		registry.GetGlobalRegistry().RegisterClient(account.id, "codex", []*registry.ModelInfo{{ID: s.model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(account.id) })
	}
	router := gin.New()
	router.GET("/v1/responses", NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(&cfg.SDKConfig, s.manager)).ResponsesWebsocket)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	s.url = "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/responses"
	return s
}

func (s *devyreAccounts) dial() *websocket.Conn {
	s.t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial(s.url, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second)) // bounds a failing test only
	return conn
}

// ask sends one request, a continuation of previous when given, and returns what came back.
func (s *devyreAccounts) ask(conn *websocket.Conn, previous string) ([]byte, error) {
	s.t.Helper()
	request := fmt.Sprintf(`{"type":"response.create","model":%q,"input":[{"type":"message","id":"msg-1"}]}`, s.model)
	if previous != "" {
		request = fmt.Sprintf(`{"type":"response.create","model":%q,"previous_response_id":%q,"input":[{"type":"message","id":"msg-2"}]}`, s.model, previous)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte(request)); err != nil {
		s.t.Fatal(err)
	}
	_, payload, err := conn.ReadMessage()
	return payload, err
}

func (s *devyreAccounts) expectServedBy(payload []byte, err error, account *devyreAccount) string {
	s.t.Helper()
	id := gjson.GetBytes(payload, "response.id").String()
	if err != nil || gjson.GetBytes(payload, "type").String() != wsEventTypeCompleted || !strings.HasPrefix(id, account.id+"-") {
		s.t.Fatalf("response = %s, err = %v, want it served by %s", payload, err, account.id)
	}
	return id
}

// expectLimit checks that the client was told the account's limit in OpenAI's own words.
func (s *devyreAccounts) expectLimit(payload []byte, err error, account *devyreAccount) {
	s.t.Helper()
	if err != nil || gjson.GetBytes(payload, "type").String() != wsEventTypeError || gjson.GetBytes(payload, "status").Int() != http.StatusTooManyRequests ||
		gjson.GetBytes(payload, "error").Raw != account.limit() {
		s.t.Fatalf("response = %s, err = %v, want OpenAI's limit %s", payload, err, account.limit())
	}
}

// expectHeld checks that the account is held until its limit resets: the next request, on a new
// socket, is refused by the router as that limit and never reaches OpenAI.
func (s *devyreAccounts) expectHeld(account *devyreAccount) {
	s.t.Helper()
	auth, ok := s.manager.GetByID(account.id)
	if !ok || !auth.Quota.Exceeded || auth.Quota.NextRecoverAt.Sub(time.Unix(account.resetsAt, 0)).Abs() > time.Second {
		s.t.Fatalf("quota = %+v, want a hold until %s", auth.Quota, time.Unix(account.resetsAt, 0))
	}
	asked := account.asked.Load()
	payload, err := s.ask(s.dial(), "")
	if err != nil || gjson.GetBytes(payload, "error.type").String() != "usage_limit_reached" || gjson.GetBytes(payload, "error.code").String() != "model_cooldown" {
		s.t.Fatalf("held, response = %s, err = %v, want the router's refusal", payload, err)
	}
	if got := account.asked.Load(); got != asked {
		s.t.Fatalf("OpenAI was asked again of a held account (%d times, then %d)", asked, got)
	}
}

func (s *devyreAccounts) expectClose(payload []byte, err error, code int, reason string) {
	s.t.Helper()
	var closed *websocket.CloseError
	if !errors.As(err, &closed) || closed.Code != code || closed.Text != reason {
		s.t.Fatalf("response = %s, err = %v, want the close %d %q", payload, err, code, reason)
	}
}

func newDevyreAccount(id string, limited bool) *devyreAccount {
	account := &devyreAccount{id: id}
	account.limited.Store(limited)
	return account
}

// The one account is used up: its client is told so on the first request, without a reconnect, and
// the account is held from there.
func TestDevyreTheLastAccountsLimitIsSaidAtOnce(t *testing.T) {
	devyreBothModes(t, func(t *testing.T, steering bool) {
		only := newDevyreAccount("only", true)
		s := newDevyreAccounts(t, steering, only)
		payload, err := s.ask(s.dial(), "")
		s.expectLimit(payload, err, only)
		if asked := only.asked.Load(); asked != 1 {
			t.Fatalf("OpenAI was asked %d times, want once", asked)
		}
		s.expectHeld(only)
	})
}

// The limit is reached in the middle of a session, on a request that continues the account's own
// response, which only a full replay could move to another account.
func TestDevyreTheLastAccountsLimitIsSaidMidSession(t *testing.T) {
	only := newDevyreAccount("only", false)
	s := newDevyreAccounts(t, false, only)
	conn := s.dial()
	payload, err := s.ask(conn, "")
	id := s.expectServedBy(payload, err, only)
	only.limited.Store(true)
	payload, err = s.ask(conn, id)
	s.expectLimit(payload, err, only)
	s.expectHeld(only)
}

// Another account serves: the socket closes unsaid, as it did, and the reconnect lands on it.
func TestDevyreALimitBesideAnotherAccountStaysUnsaid(t *testing.T) {
	first, second := newDevyreAccount("first", true), newDevyreAccount("second", false)
	s := newDevyreAccounts(t, false, first, second)
	payload, err := s.ask(s.dial(), "")
	s.expectClose(payload, err, websocket.CloseTryAgainLater, "upstream 429 usage_limit_reached")
	payload, err = s.ask(s.dial(), "")
	s.expectServedBy(payload, err, second)
	if a, b := first.asked.Load(), second.asked.Load(); a != 1 || b != 1 {
		t.Fatalf("the accounts were asked %d and %d times, want once each", a, b)
	}

	// Both used up, the client is told as the last one is.
	second.limited.Store(true)
	payload, err = s.ask(s.dial(), "")
	s.expectLimit(payload, err, second)
	if a := first.asked.Load(); a != 1 {
		t.Fatalf("the held account was asked again (%d times)", a)
	}
}

func TestDevyreALimitMidSessionBesideAnotherAccountAsksForAReplay(t *testing.T) {
	first, second := newDevyreAccount("first", false), newDevyreAccount("second", false)
	s := newDevyreAccounts(t, false, first, second)
	conn := s.dial()
	payload, err := s.ask(conn, "")
	id := s.expectServedBy(payload, err, first)
	first.limited.Store(true)
	payload, err = s.ask(conn, id)
	s.expectClose(payload, err, websocket.CloseServiceRestart, wsHTTPReplayRequiredCloseReason)
	payload, err = s.ask(s.dial(), "")
	s.expectServedBy(payload, err, second)
}
