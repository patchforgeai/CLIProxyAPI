package management

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// devyreLiveLongLived is what asks for the live check of a long-lived token: it reaches Anthropic
// with a sign-in the person makes by hand, so it runs only when they ask, in no CI job.
const devyreLiveLongLived = "ANVIL_TEST_CLAUDE_LONG_LIVED"

// TestDevyreALongLivedTokenAgainstAnthropic is the check the owner runs once by hand, the two
// requests that had never met Anthropic among its steps (round 6 of Anvil's convenience audit,
// F1; router.md, "A live check of the long-lived token"): a long-lived token made through the
// router's own sign-in (its start, the caller's loopback listener as Anvil's server runs one, the
// callback, the exchange and the save), in a throwaway home; the carry's check of it; a count with
// it as a session's count is sent; its removal, which revokes it and proves the revocation; and the
// check after, which must read it as ended. Never a token in its output: the router's lines say
// each step's answer, and its own say what each came to.
func TestDevyreALongLivedTokenAgainstAnthropic(t *testing.T) {
	if os.Getenv(devyreLiveLongLived) != "1" {
		t.Skip(devyreLiveLongLived + "=1 runs it: it reaches Anthropic with a sign-in made by hand")
	}
	t.Setenv("MANAGEMENT_PASSWORD", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	authDir := filepath.Join(home, "auths")
	if err := os.MkdirAll(authDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{AuthDir: authDir}
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(cfg, manager)
	store := &memoryAuthStore{}
	h.tokenStore = store
	gin.SetMode(gin.TestMode)
	routes := gin.New()
	routes.GET("/v8/management/oauth/auth-url", h.StartOAuthV8)
	routes.POST("/v8/management/oauth/callback", h.PostOAuthCallback)
	routes.GET("/v8/management/oauth/status", h.GetAuthStatus)
	management := httptest.NewServer(routes)
	defer management.Close()

	// The caller's own loopback listener, as Anvil's server runs one for every sign-in (its
	// oauth.ts): it hands the code and state the browser brings to the callback route.
	listener, errListen := net.Listen("tcp", "127.0.0.1:0")
	if errListen != nil {
		t.Fatal(errListen)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	callback := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if r.URL.Path != "/callback" || query.Get("state") == "" {
			http.Error(w, "not a sign-in's callback", http.StatusBadRequest)
			return
		}
		body, _ := json.Marshal(map[string]string{
			"provider": "claude", "code": query.Get("code"), "state": query.Get("state"), "error": query.Get("error"),
		})
		answer, errPost := http.Post(management.URL+"/v8/management/oauth/callback", "application/json", strings.NewReader(string(body)))
		if errPost != nil {
			http.Error(w, "the router did not take the callback", http.StatusBadGateway)
			return
		}
		_ = answer.Body.Close()
		_, _ = fmt.Fprintln(w, "Signed in. The check goes on in the terminal.")
	})}
	go func() { _ = callback.Serve(listener) }()
	defer func() { _ = callback.Close() }()

	// 1. The sign-in, as Anvil starts every Claude sign-in: a long-lived token, its redirect on the
	// caller's own port.
	started := devyreLiveGet(t, management.URL+"/v8/management/oauth/auth-url?provider=claude&long_lived=1&redirect_port="+fmt.Sprint(port))
	authURL, state := started["url"], started["state"]
	if authURL == "" || state == "" {
		t.Fatalf("the sign-in did not start: %v", started)
	}
	_, _ = fmt.Fprintf(os.Stderr, "\nOpen this address in a browser, and sign in to the Claude account to make, check and end a token of (its other sign-ins are untouched):\n\n  %s\n\n", authURL)
	deadline := time.Now().Add(6 * time.Minute)
	for {
		status := devyreLiveGet(t, management.URL+"/v8/management/oauth/status?state="+url.QueryEscape(state))
		if status["status"] == "ok" {
			break
		}
		if status["status"] == "error" {
			t.Fatalf("the sign-in failed: %s", status["error"])
		}
		if time.Now().After(deadline) {
			t.Fatal("no sign-in came within six minutes")
		}
		time.Sleep(time.Second)
	}
	records, _ := store.List(context.Background())
	if len(records) != 1 {
		t.Fatalf("%d sign-ins saved, want the one made", len(records))
	}
	storage, ok := records[0].Storage.(*claude.ClaudeTokenStorage)
	if !ok || strings.TrimSpace(storage.AccessToken) == "" {
		t.Fatalf("the sign-in saved no token: %T", records[0].Storage)
	}
	if !storage.SetupToken {
		t.Fatalf("Claude gave a four-week sign-in, not a long-lived token (the router's line says why)")
	}
	t.Logf("1. made: a long-lived token, its sign-in ending %s, scope %q", storage.RefreshTokenExpiresAt, storage.Scope)
	devyreLiveAfterSignIn(t, context.Background(), h, manager, records[0].FileName, storage)
}

// devyreLiveAfterSignIn is the live check's steps after the sign-in made the token kept in storage
// under name: the carry's check, a count, the removal that revokes it and proves it, and the check
// after (TestDevyreALongLivedTokenAgainstAnthropic; TestDevyreTheLiveCheckGoesThroughItsSteps runs
// them against answers made here).
func devyreLiveAfterSignIn(t *testing.T, ctx context.Context, h *Handler, manager *coreauth.Manager, name string, storage *claude.ClaudeTokenStorage) {
	t.Helper()
	token := storage.AccessToken
	cfg := h.cfg

	// 2. The carry's check, as a computer the token is carried to asks it before it replaces a
	// sign-in there that serves: its own, never the stand-in this package's tests check with.
	if status, ended := devyreAskCarriedToken(ctx, h, name, "", token); status != http.StatusOK || ended != "" {
		t.Fatalf("2. the carry's check answered %d %q, want 200: a carried token would never replace a working sign-in", status, ended)
	}
	t.Log("2. checked: the carry's check answered 200")

	// 3. A count with it, as a session's count is sent with the sign-in it runs on.
	metadata := map[string]any{}
	raw, _ := json.Marshal(storage)
	if err := json.Unmarshal(raw, &metadata); err != nil {
		t.Fatal(err)
	}
	devyreLongLivedFileIn(t, manager, cfg.AuthDir, name, metadata)
	signIn, _ := manager.GetByID(name)
	counted, errCount := executor.NewClaudeExecutor(cfg).CountTokens(ctx, signIn, cliproxyexecutor.Request{
		Model:   "claude-haiku-4-5",
		Payload: []byte(`{"model":"claude-haiku-4-5","messages":[{"role":"user","content":"How many tokens is this?"}]}`),
	}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("claude")})
	if errCount != nil {
		t.Fatalf("3. a count with it failed: %v", errCount)
	}
	var count struct {
		InputTokens int `json:"input_tokens"`
	}
	if err := json.Unmarshal(counted.Payload, &count); err != nil || count.InputTokens <= 0 {
		t.Fatalf("3. a count with it answered %s", counted.Payload)
	}
	t.Logf("3. counted: %d input tokens", count.InputTokens)

	// 4. Its removal, which revokes it and proves the revocation: a count took it before, and
	// refuses it after.
	removed := devyreDelete(t, h, name)
	if removed["long_lived_token"] != "ended" {
		t.Fatalf("4. its removal answered %v, want the token ended: the router's lines say what each revocation and count answered", removed)
	}
	t.Log("4. revoked: its removal proved the token ended")

	// 5. The carry's check after, which reads it as ended in the API's own words: a carried token
	// that was revoked is refused, never asked again forever.
	status, ended := devyreAskCarriedToken(ctx, h, name, "", token)
	if ended != tokenrefresh.KindRevoked && ended != tokenrefresh.KindEnded {
		_, errAfter := executor.NewClaudeExecutor(cfg).CountTokens(ctx, signIn, cliproxyexecutor.Request{
			Model: "claude-haiku-4-5", Payload: []byte(`{"model":"claude-haiku-4-5","messages":[{"role":"user","content":"foo"}]}`),
		}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("claude")})
		t.Fatalf("5. the check after its revocation answered %d without the words of an ended token: %v", status, errAfter)
	}
	t.Logf("5. ended: the check after answered %d, %s", status, ended)
}

// devyreLiveGet asks the management route at address and returns its answer's words.
func devyreLiveGet(t *testing.T, address string) map[string]string {
	t.Helper()
	answer, err := http.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = answer.Body.Close() }()
	said := map[string]string{}
	var raw map[string]any
	if errDecode := json.NewDecoder(answer.Body).Decode(&raw); errDecode != nil {
		t.Fatalf("%s: %v", address, errDecode)
	}
	for key, value := range raw {
		said[key] = fmt.Sprint(value)
	}
	return said
}

// devyreAnswering answers every request a test sends through the executor's transport.
type devyreAnswering func(*http.Request) (*http.Response, error)

func (answer devyreAnswering) RoundTrip(req *http.Request) (*http.Response, error) {
	return answer(req)
}

// The live check's steps after the sign-in go through as they will against Anthropic, against
// answers made here (no request reaches a real host): the check and the count are taken, the
// removal revokes the token it made, and the check after reads it ended.
func TestDevyreTheLiveCheckGoesThroughItsSteps(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	cfg := &config.Config{AuthDir: t.TempDir()}
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(cfg, manager)
	h.tokenStore = &memoryAuthStore{}
	made := "sk-ant-oat01-devyre-made-up-for-the-test"
	revoked := false
	previous := devyreRevokeLongLived
	devyreRevokeLongLived = func(_ context.Context, _ *Handler, token *devyreLongLivedToken) claude.RevokeOutcome {
		revoked = token.accessToken == made && token.revocationToken == "devyre-test-grant"
		return claude.RevokeEnded
	}
	t.Cleanup(func() { devyreRevokeLongLived = previous })
	counts := 0
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", devyreAnswering(func(req *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(req.URL.String(), "https://api.anthropic.com/v1/messages/count_tokens") || req.Header.Get("Authorization") != "Bearer "+made {
			t.Fatalf("unexpected %s %s", req.Method, req.URL)
		}
		counts++
		status, body := http.StatusOK, `{"input_tokens":12}`
		if revoked {
			status, body = http.StatusUnauthorized, `{"type":"error","error":{"type":"authentication_error","message":"OAuth token has been revoked. Please obtain a new token."}}`
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	}))
	year := time.Now().Add(365 * 24 * time.Hour).UTC()
	devyreLiveAfterSignIn(t, ctx, h, manager, "claude-someone@example.com.json", &claude.ClaudeTokenStorage{
		AccessToken: made, RevocationToken: "devyre-test-grant", SetupToken: true, Scope: claude.LongLivedScope,
		Email: "someone@example.com", AccountUUID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		Expire: year.Format(time.RFC3339), RefreshTokenExpiresAt: year.Format(time.RFC3339),
	})
	if !revoked || counts != 3 {
		t.Fatalf("revoked %v after %d counts, want the token made revoked, after the check, the count and the check after", revoked, counts)
	}
}
