package management

import (
	"context"
	"encoding/json"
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
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quotareading"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyre: Anvil's Claude accounts sign in with Claude Code's long-lived token (2026-12-01).

func devyreAuthorizeScope(t *testing.T, router http.Handler, query string) (int, string, string) {
	t.Helper()
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v8/management/oauth/auth-url?"+query, nil))
	var payload struct {
		URL   string `json:"url"`
		State string `json:"state"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &payload)
	if payload.State != "" {
		t.Cleanup(func() { CompleteOAuthSession(payload.State) })
	}
	if w.Code != http.StatusOK {
		return w.Code, "", ""
	}
	authURL, errParse := url.Parse(payload.URL)
	if errParse != nil {
		t.Fatalf("parse %q: %v", payload.URL, errParse)
	}
	return w.Code, authURL.Query().Get("scope"), authURL.Query().Get("redirect_uri")
}

func TestDevyreAClaudeSignInAsksForALongLivedTokenWhenTold(t *testing.T) {
	router, _ := devyreOAuthRouter(t)
	if status, scope, _ := devyreAuthorizeScope(t, router, "provider=claude"); status != http.StatusOK || scope != claude.ClaudeOAuthScope {
		t.Fatalf("without long_lived: %d %q, want a login's scope", status, scope)
	}
	for query, redirect := range map[string]string{
		"provider=claude&long_lived=1":                       claude.RedirectURI,
		"provider=claude&long_lived=true&redirect_port=5123": "http://localhost:5123/callback",
		"provider=claude&long_lived=1&manual_redirect=1":     claude.ManualRedirectURI,
	} {
		status, scope, got := devyreAuthorizeScope(t, router, query)
		if status != http.StatusOK || scope != claude.LongLivedScope || got != redirect {
			t.Fatalf("%s: %d %q %q, want the inference scope alone and %q", query, status, scope, got, redirect)
		}
	}
	if status, _, _ := devyreAuthorizeScope(t, router, "provider=claude&long_lived=yes"); status != http.StatusBadRequest {
		t.Fatalf("long_lived=yes: %d, want 400", status)
	}
}

// devyreLongLivedFile registers a credential of a file in authDir with metadata.
func devyreLongLivedFile(t *testing.T, authDir, name string, metadata map[string]any) *coreauth.Manager {
	t.Helper()
	path := filepath.Join(authDir, name)
	if err := os.WriteFile(path, []byte(`{"type":"claude"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(context.Background(), &coreauth.Auth{
		ID: name, FileName: name, Provider: "claude",
		Attributes: map[string]string{"path": path},
		Metadata:   metadata,
	}); err != nil {
		t.Fatal(err)
	}
	return manager
}

func devyreDelete(t *testing.T, h *Handler, name string) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/v8/management/credentials?name="+url.QueryEscape(name), nil)
	h.DeleteAuthFile(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	var answer map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	return answer
}

// Removing a long-lived token's account ends the token at Anthropic, both of its tokens asked,
// and the answer says whether an answer said it ended; any other credential's removal asks nothing.
func TestDevyreRemovingALongLivedTokenEndsIt(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	var asked []*devyreLongLivedToken
	said := true
	previous := devyreRevokeLongLived
	devyreRevokeLongLived = func(_ context.Context, _ *Handler, token *devyreLongLivedToken) bool {
		asked = append(asked, token)
		return said
	}
	t.Cleanup(func() { devyreRevokeLongLived = previous })

	long := map[string]any{
		"type": "claude", "access_token": "devyre-test-long-lived", "refresh_token": "",
		coreauth.MetadataLongLived: true, coreauth.MetadataRevocationToken: "devyre-test-grant",
		"expired": time.Now().Add(300 * 24 * time.Hour).Format(time.RFC3339),
	}
	for _, ended := range []bool{true, false} {
		said = ended
		asked = nil
		authDir := t.TempDir()
		name := "claude-0a1b2c3d-someone@example.com.json"
		h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, long))
		h.tokenStore = &memoryAuthStore{}
		answer := devyreDelete(t, h, name)
		want := map[bool]string{true: "ended", false: "left"}[ended]
		if answer["long_lived_token"] != want {
			t.Fatalf("answer %v, want long_lived_token %q", answer, want)
		}
		if len(asked) != 1 || asked[0].accessToken != "devyre-test-long-lived" || asked[0].revocationToken != "devyre-test-grant" {
			t.Fatalf("revocations asked %+v, want the token and its grant's once", asked)
		}
	}

	asked = nil
	authDir := t.TempDir()
	name := "claude-0a1b2c3d-other@example.com.json"
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, map[string]any{
		"type": "claude", "access_token": "a", "refresh_token": "r",
	}))
	h.tokenStore = &memoryAuthStore{}
	answer := devyreDelete(t, h, name)
	if _, said := answer["long_lived_token"]; said || len(asked) != 0 {
		t.Fatalf("a four-week sign-in's removal: answer %v, %d revocations, want neither", answer, len(asked))
	}
}

// A new sign-in that replaces a long-lived token ends the old one, never the one it keeps.
func TestDevyreASignInEndsTheLongLivedTokenItReplaces(t *testing.T) {
	asked := make(chan *devyreLongLivedToken, 2)
	previous := devyreRevokeLongLived
	devyreRevokeLongLived = func(_ context.Context, _ *Handler, token *devyreLongLivedToken) bool {
		asked <- token
		return true
	}
	t.Cleanup(func() { devyreRevokeLongLived = previous })
	grace := devyreReplacedTokenGrace
	devyreReplacedTokenGrace = 300 * time.Millisecond
	t.Cleanup(func() { devyreReplacedTokenGrace = grace })
	authDir := t.TempDir()
	name := "claude-0a1b2c3d-someone@example.com.json"
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, map[string]any{
		"type": "claude", "access_token": "devyre-test-old", coreauth.MetadataLongLived: true,
	}))
	replaced := h.devyreLongLivedTokenOf(name)
	h.devyreEndReplacedLongLivedToken(replaced, "devyre-test-old")
	h.devyreEndReplacedLongLivedToken(replaced, "devyre-test-new")
	// Not at once: requests already sent with it finish first.
	select {
	case token := <-asked:
		t.Fatalf("the replaced token %q was ended at once", token.accessToken)
	case <-time.After(100 * time.Millisecond):
	}
	select {
	case token := <-asked:
		if token.accessToken != "devyre-test-old" {
			t.Fatalf("ended %q, want the replaced token", token.accessToken)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the replaced token was never ended")
	}
	select {
	case token := <-asked:
		t.Fatalf("a second revocation for %q: the token kept was ended", token.accessToken)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestDevyreTheListingSaysALongLivedToken(t *testing.T) {
	entry := gin.H{}
	devyreAddSignIn(entry, &coreauth.Auth{Provider: "claude", Metadata: map[string]any{
		"access_token": "a", coreauth.MetadataLongLived: true,
		"expired":                     "2027-12-01T10:00:00Z",
		coreauth.MetadataSignInEndsAt: "2027-12-01T10:00:00Z",
	}})
	signIn := entry["sign_in"].(gin.H)
	if signIn["long_lived"] != true || signIn["renews"] != false || signIn["ends_at"] == nil {
		t.Fatalf("sign_in %v, want long_lived, not renewed, with its end", signIn)
	}
	entry = gin.H{}
	devyreAddSignIn(entry, &coreauth.Auth{Provider: "claude", Metadata: map[string]any{"access_token": "a", "refresh_token": "r"}})
	if _, said := entry["sign_in"].(gin.H)["long_lived"]; said {
		t.Fatal("a four-week sign-in is listed as long-lived")
	}
}

// The attack's finding 7: a reading another computer took reaches this computer's routing, as
// `passed`, the newer reading of each window winning.
func TestDevyreAPassedReadingReachesRouting(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)
	authDir := t.TempDir()
	name := "claude-0a1b2c3d-passed@example.com.json"
	manager := devyreLongLivedFile(t, authDir, name, map[string]any{"type": "claude", "access_token": "a", coreauth.MetadataLongLived: true})
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	auth, _ := manager.GetByID(name)
	index := auth.EnsureIndex()
	t.Cleanup(func() { quotareading.Default().Forget(name) })
	post := func(body string) int {
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodPost, "/v8/management/routing/quota-readings", strings.NewReader(body))
		ctx.Request.Header.Set("Content-Type", "application/json")
		h.PassRoutingQuotaReading(ctx)
		return rec.Code
	}
	read := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	resets := time.Now().Add(3 * time.Hour).UTC().Format(time.RFC3339)
	if code := post(`{"auth_index":"` + index + `","windows":[{"id":"5h","used_percent":40,"resets_at":"` + resets + `","observed_at":"` + read + `"},{"id":"7d:fable","used_percent":10,"observed_at":"` + read + `"},{"id":"nope","used_percent":1,"observed_at":"` + read + `"}]}`); code != http.StatusOK {
		t.Fatalf("pass: %d", code)
	}
	got := quotareading.Default().Get(name)
	if len(got.Windows) != 2 || got.Windows[0].Source != quotareading.SourcePassed {
		t.Fatalf("stored %+v, want the two known windows, passed", got.Windows)
	}
	if code := post(`{"auth_index":"nope","windows":[]}`); code != http.StatusNotFound {
		t.Fatalf("unknown credential: %d, want 404", code)
	}
	if code := post(`not json`); code != http.StatusBadRequest {
		t.Fatalf("bad body: %d, want 400", code)
	}
}

// The listing says what the server reads of a long-lived token: inference-only, the plan its
// profile lookup gave, and a hold for its terms.
func TestDevyreTheListingSaysAnInferenceOnlyTokenAndItsPlan(t *testing.T) {
	entry := gin.H{}
	devyreAddSignIn(entry, &coreauth.Auth{Provider: "claude", Metadata: map[string]any{
		"access_token": "a", "refresh_token": "r", "scope": "user:inference",
		"profile_plan": map[string]any{"account": map[string]any{"has_claude_pro": true}},
	}})
	signIn := entry["sign_in"].(gin.H)
	if signIn["inference_only"] != true || signIn["long_lived"] != nil || signIn["profile_plan"] == nil {
		t.Fatalf("sign_in %v, want inference-only, renewing, with its plan", signIn)
	}
	if _, held := entry["terms_held"]; held {
		t.Fatal("a token never refused for its terms is listed as held")
	}
}
