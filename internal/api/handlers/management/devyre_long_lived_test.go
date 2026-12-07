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
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authdir"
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
	manager := coreauth.NewManager(nil, nil, nil)
	devyreLongLivedFileIn(t, manager, authDir, name, metadata)
	return manager
}

// devyreLongLivedFileIn registers one more credential, its file written, in manager.
func devyreLongLivedFileIn(t *testing.T, manager *coreauth.Manager, authDir, name string, metadata map[string]any) {
	t.Helper()
	path := filepath.Join(authDir, name)
	if err := os.WriteFile(path, []byte(`{"type":"claude"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Register(context.Background(), &coreauth.Auth{
		ID: name, FileName: name, Provider: "claude",
		Attributes: map[string]string{"path": path},
		Metadata:   metadata,
	}); err != nil {
		t.Fatal(err)
	}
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
	devyreRevokeLongLived = func(_ context.Context, _ *Handler, token *devyreLongLivedToken) claude.RevokeOutcome {
		asked = append(asked, token)
		return devyreSaid(said)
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

	// A removal within ten minutes of a renewal: the replaced token the file kept to end is ended
	// with it, and the answer says "left" unless every one of them was (the attack's third round).
	for _, ended := range []bool{true, false} {
		said = ended
		asked = nil
		authDir := t.TempDir()
		name := "claude-0a1b2c3d-renewed@example.com.json"
		kept := map[string]any{}
		for key, value := range long {
			kept[key] = value
		}
		kept[coreauth.MetadataReplacedTokens] = []any{map[string]any{"access_token": "devyre-test-replaced", "due_at": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)}}
		h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, kept))
		h.tokenStore = &memoryAuthStore{}
		answer := devyreDelete(t, h, name)
		want := map[bool]string{true: "ended", false: "left"}[ended]
		if answer["long_lived_token"] != want || len(asked) != 2 || asked[1].accessToken != "devyre-test-replaced" {
			t.Fatalf("answer %v after %d revocations, want %q and the replaced token ended too", answer, len(asked), want)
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

// A new sign-in that replaces a long-lived token ends the old one once it is due, never the one it
// keeps. The replaced token is kept in the new sign-in's file until then, so a router stopped
// before it was due ends it at its next start (the attack's second round, a nit); one whose end
// could not be proved is listed as left for 30 days.
func TestDevyreASignInEndsTheLongLivedTokenItReplaces(t *testing.T) {
	var asked []string
	said := true
	previous := devyreRevokeLongLived
	devyreRevokeLongLived = func(_ context.Context, _ *Handler, token *devyreLongLivedToken) claude.RevokeOutcome {
		asked = append(asked, token.accessToken+" "+token.revocationToken)
		return devyreSaid(said)
	}
	t.Cleanup(func() { devyreRevokeLongLived = previous })
	authDir := t.TempDir()
	name := "claude-0a1b2c3d-someone@example.com.json"
	manager := devyreLongLivedFile(t, authDir, name, map[string]any{
		"type": "claude", "access_token": "devyre-test-old", coreauth.MetadataLongLived: true,
		coreauth.MetadataRevocationToken: "devyre-test-grant",
	})
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	now := time.Now()
	signIn := func(token string) *coreauth.Auth {
		record := &coreauth.Auth{ID: name, Provider: "claude", FileName: name, Metadata: map[string]any{
			"type": "claude", "access_token": token, coreauth.MetadataLongLived: true,
		}}
		h.devyreKeepReplacedTokens(record, name, token, false, "", now)
		return record
	}
	// The sign-in kept the very token: nothing to end.
	if kept := signIn("devyre-test-old"); kept.Metadata[coreauth.MetadataReplacedTokens] != nil {
		t.Fatalf("a sign-in that kept its token keeps %v to end", kept.Metadata[coreauth.MetadataReplacedTokens])
	}
	record := signIn("devyre-test-new")
	if _, err := manager.Update(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	// Not before it is due: requests already sent with it finish first.
	h.devyreSettleReplacedTokens(context.Background(), now.Add(devyreReplacedTokenGrace-time.Minute))
	if len(asked) != 0 {
		t.Fatalf("ended %v before it was due", asked)
	}
	// Due (a router stopped meanwhile and started again: the file kept it), its answer unproved.
	said = false
	settled := now.Add(devyreReplacedTokenGrace + time.Minute)
	h.devyreSettleReplacedTokens(context.Background(), settled)
	if len(asked) != 1 || asked[0] != "devyre-test-old devyre-test-grant" {
		t.Fatalf("ended %v, want the replaced token and its grant once", asked)
	}
	cur, _ := manager.GetByID(name)
	if cur.Metadata[coreauth.MetadataReplacedTokens] != nil {
		t.Fatalf("still keeps %v once asked", cur.Metadata[coreauth.MetadataReplacedTokens])
	}
	entry := gin.H{}
	devyreAddSignIn(entry, cur)
	if left, ok := entry["replaced_token_left"].(time.Time); !ok || !left.Equal(settled.UTC().Truncate(time.Second)) {
		t.Fatalf("listed %v, want the replaced token left since it was asked", entry["replaced_token_left"])
	}
	// Asked once only; 30 days on the note goes.
	h.devyreSettleReplacedTokens(context.Background(), settled.Add(time.Hour))
	if len(asked) != 1 {
		t.Fatalf("asked again: %v", asked)
	}
	h.devyreSettleReplacedTokens(context.Background(), settled.Add(devyreReplacedTokenLeftFor+time.Hour))
	cur, _ = manager.GetByID(name)
	if _, still := cur.Metadata[coreauth.MetadataReplacedTokenLeft]; still {
		t.Fatal("a replaced token's note outlived its 30 days")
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
	if since, said := signIn["refused_since"]; !said || since != nil {
		t.Fatalf("refused_since %v (listed %v), want null: a router that keeps none says so", since, said)
	}
	// The file keeps since when the API has refused it: listed, so a supervising app reads its
	// absence as a request having worked since (the attack's fourth round).
	entry = gin.H{}
	devyreAddSignIn(entry, &coreauth.Auth{Provider: "claude", Metadata: map[string]any{
		"access_token": "a", coreauth.MetadataLongLived: true, "expired": "2027-12-01T10:00:00Z",
		coreauth.MetadataAPIRefusedSince: "2026-12-02T08:00:00Z",
	}})
	if since, ok := entry["sign_in"].(gin.H)["refused_since"].(time.Time); !ok || !since.Equal(time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("listed refused_since %v, want the file's", entry["sign_in"].(gin.H)["refused_since"])
	}
	entry = gin.H{}
	devyreAddSignIn(entry, &coreauth.Auth{Provider: "claude", Metadata: map[string]any{"access_token": "a", "refresh_token": "r"}})
	if _, said := entry["sign_in"].(gin.H)["long_lived"]; said {
		t.Fatal("a four-week sign-in is listed as long-lived")
	}
	for _, field := range []string{"reads_refused_since", "read_works_at", "read_renewed_at"} {
		if _, said := entry["sign_in"].(gin.H)[field]; said {
			t.Fatalf("%s listed of a sign-in whose reads nobody refused or answered", field)
		}
	}
}

// Since when its reads are refused, and when a read last worked after a request's refusal, are
// listed (round 11 of Anvil's convenience audit, F5 and A1).
func TestDevyreTheListingSaysWhatItsReadsMeet(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	auth := &coreauth.Auth{ID: "codex-reads.json", Provider: "codex", Metadata: map[string]any{
		"access_token": "a", "refresh_token": "r",
		"expired": time.Now().Add(5 * 24 * time.Hour).UTC().Format(time.RFC3339),
	}}
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatalf("register: %v", err)
	}
	held, _ := manager.GetByID(auth.ID)
	manager.NoteReadRefused(context.Background(), held, "token invalidated")
	refused, _ := manager.GetByID(auth.ID)
	entry := gin.H{}
	devyreAddSignIn(entry, refused)
	since, ok := entry["sign_in"].(gin.H)["reads_refused_since"].(time.Time)
	if !ok || since.After(time.Now()) {
		t.Fatalf("reads_refused_since %v, want since its read was refused", entry["sign_in"].(gin.H)["reads_refused_since"])
	}
	// A read renewed its token in this hold (kept in its file): listed with it (A/B's F8 of round 13).
	entry = gin.H{}
	renewedAt := time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)
	marked := refused.Clone()
	marked.Metadata[coreauth.MetadataReadRenewedAt] = renewedAt.Format(time.RFC3339Nano)
	devyreAddSignIn(entry, marked)
	if at, ok := entry["sign_in"].(gin.H)["read_renewed_at"].(time.Time); !ok || !at.Equal(renewedAt) {
		t.Fatalf("read_renewed_at %v, want the hold's renewal", entry["sign_in"].(gin.H)["read_renewed_at"])
	}
	manager.NoteReadAnswered(context.Background(), refused)
	answered, _ := manager.GetByID(auth.ID)
	entry = gin.H{}
	devyreAddSignIn(entry, answered)
	if _, said := entry["sign_in"].(gin.H)["reads_refused_since"]; said {
		t.Fatal("reads_refused_since listed after a read worked")
	}
	if _, ok := entry["sign_in"].(gin.H)["read_works_at"].(time.Time); !ok {
		t.Fatalf("read_works_at %v, want the read that worked", entry["sign_in"].(gin.H)["read_works_at"])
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
	// Read no later than it arrived: a clock ahead never outranks a reading taken here after it.
	ahead := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if code := post(`{"auth_index":"` + index + `","windows":[{"id":"5h","used_percent":50,"observed_at":"` + ahead + `"}]}`); code != http.StatusOK {
		t.Fatalf("pass ahead: %d", code)
	}
	if got := quotareading.Default().Get(name); got.Windows[0].ObservedAt.After(time.Now()) {
		t.Fatalf("a window read ahead kept %v", got.Windows[0].ObservedAt)
	}
	// Only an inference-only token's reading: a four-week sign-in's usage the router reads itself.
	other := "claude-0a1b2c3d-renewed@example.com.json"
	devyreLongLivedFileIn(t, manager, authDir, other, map[string]any{"type": "claude", "access_token": "b", "refresh_token": "r"})
	renewed, _ := manager.GetByID(other)
	t.Cleanup(func() { quotareading.Default().Forget(other) })
	if code := post(`{"auth_index":"` + renewed.EnsureIndex() + `","windows":[{"id":"5h","used_percent":1,"observed_at":"` + read + `"}]}`); code != http.StatusBadRequest {
		t.Fatalf("a four-week sign-in's reading: %d, want 400", code)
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

// Round 5 of the audit, finding 2, and its attack: after Claude refuses an account's long-lived
// token, that account's sign-ins on this router ask for four weeks (a login's scope) for a day,
// kept in the auth folder, so a restart keeps it; another account's, and the first after the day,
// ask for a long-lived token again. A long-lived token given lets go of it. A sign-in that went on
// as a four-week one is listed so.
func TestDevyreAnAccountsSignInsAfterARefusalAskForFourWeeksForADay(t *testing.T) {
	gin.SetMode(gin.TestMode)
	authDir := filepath.Join(t.TempDir(), "auths")
	if err := os.MkdirAll(authDir, 0o700); err != nil {
		t.Fatal(err)
	}
	routerOf := func() (*gin.Engine, *Handler) {
		handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
		router := gin.New()
		router.GET("/v8/management/oauth/auth-url", handler.StartOAuthV8)
		return router, handler
	}
	router, handler := routerOf()
	ada := devyreAccountKey("Ada@Example.com ")
	if ada != devyreAccountKey("ada@example.com") || len(ada) != 16 {
		t.Fatalf("key %q, want 16 hex digits of the trimmed, lower-cased address", ada)
	}
	refusal := claude.LongLivedRefusal{At: time.Now().Add(-23 * time.Hour).UTC().Format(time.RFC3339), Status: http.StatusBadRequest, Answer: "invalid_request"}
	handler.devyreRefusals().note(refusal, time.Now(), ada)
	scopeOf := func(router *gin.Engine, query string) string {
		status, scope, _ := devyreAuthorizeScope(t, router, query)
		if status != http.StatusOK {
			t.Fatalf("%s: %d", query, status)
		}
		return scope
	}
	if scope := scopeOf(router, "provider=claude&long_lived=1&for_account="+ada); scope != claude.ClaudeOAuthScope {
		t.Fatalf("within the day: %q, want a login's scope", scope)
	}
	if scope := scopeOf(router, "provider=claude&long_lived=1&for_account="+devyreAccountKey("kai@example.com")); scope != claude.LongLivedScope {
		t.Fatalf("another account: %q, want a long-lived token's scope", scope)
	}
	if scope := scopeOf(router, "provider=claude&long_lived=1"); scope != claude.LongLivedScope {
		t.Fatalf("an account added: %q, want a long-lived token's scope", scope)
	}
	// After a restart: the refusal read from the auth folder.
	restarted, _ := routerOf()
	if scope := scopeOf(restarted, "provider=claude&long_lived=1&for_account="+ada); scope != claude.ClaudeOAuthScope {
		t.Fatalf("after a restart: %q, want a login's scope", scope)
	}
	if raw, err := os.ReadFile(filepath.Join(authDir, devyreLongLivedRefusalsFile)); err != nil || strings.Contains(string(raw), "example.com") {
		t.Fatalf("kept %q (%v), want the refusal kept, naming no address", raw, err)
	}
	// Past the day: long-lived again, once.
	handler.devyreRefusals().note(claude.LongLivedRefusal{At: time.Now().Add(-25 * time.Hour).UTC().Format(time.RFC3339)}, time.Now(), ada)
	if scope := scopeOf(router, "provider=claude&long_lived=1&for_account="+ada); scope != claude.LongLivedScope {
		t.Fatalf("past the day: %q, want a long-lived token's scope", scope)
	}
	if status, _, _ := devyreAuthorizeScope(t, router, "provider=claude&long_lived=1&for_account=ada@example.com"); status != http.StatusBadRequest {
		t.Fatalf("an address as for_account: %d, want 400", status)
	}
	// What a sign-in that went through keeps: a four-week one's refusal, for its address and the
	// account it was for; a long-lived one lets go of it.
	bundle := &claude.ClaudeAuthBundle{TokenData: claude.ClaudeTokenData{Email: "kai@example.com", LongLivedRefused: &claude.LongLivedRefusal{Status: http.StatusForbidden}}}
	handler.devyreNoteSignInKind(bundle, nil, devyreAnyAccount)
	if _, refused := handler.devyreRefusals().within(devyreAccountKey("kai@example.com"), time.Now()); !refused {
		t.Fatal("a four-week sign-in's refusal is not kept for its account")
	}
	handler.devyreNoteSignInKind(&claude.ClaudeAuthBundle{TokenData: claude.ClaudeTokenData{Email: "kai@example.com", LongLived: true}}, nil, devyreAnyAccount)
	if _, refused := handler.devyreRefusals().within(devyreAccountKey("kai@example.com"), time.Now()); refused {
		t.Fatal("a long-lived token given does not let go of the refusal")
	}
	// One asked for four weeks for a refusal kept carries it as why.
	kept := &claude.ClaudeAuthBundle{TokenData: claude.ClaudeTokenData{Email: "ada@example.com"}}
	handler.devyreNoteSignInKind(kept, &refusal, ada)
	if kept.TokenData.LongLivedRefused == nil || kept.TokenData.LongLivedRefused.Answer != "invalid_request" {
		t.Fatalf("a four-week sign-in for a refusal kept: %+v, want the refusal as why", kept.TokenData.LongLivedRefused)
	}

	entry := gin.H{}
	devyreAddSignIn(entry, &coreauth.Auth{Provider: "claude", Metadata: map[string]any{
		"access_token": "a", "refresh_token": "r", "scope": "user:inference",
		coreauth.MetadataLongLivedRefused: map[string]any{"at": "2026-12-08T09:00:00Z", "status": float64(400), "answer": "invalid_request"},
	}})
	refused, ok := entry["sign_in"].(gin.H)["long_lived_refused"].(gin.H)
	if !ok || refused["status"] != 400 || refused["answer"] != "invalid_request" || !refused["at"].(time.Time).Equal(time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("listed %v, want the refusal with when, its status and words", entry["sign_in"])
	}
	if !coreauth.IsAuthTokenPayloadKey(coreauth.MetadataLongLivedRefused) {
		t.Fatal("a four-week sign-in's refusal would be merged into the next sign-in, which asks for a long-lived token again")
	}
}

// Anvil's round 5 audit, A4: the /v8 listing says a router runs without a hold on its auth folder.
func TestDevyreTheListingSaysAFolderWithoutAHold(t *testing.T) {
	t.Cleanup(func() { authdir.SetUnheld(false) })
	if said := (&Handler{}).devyreFolderSaid(gin.H{}, true); said["auth_folder_unlocked"] != nil {
		t.Fatalf("listed %v while the folder is held", said)
	}
	authdir.SetUnheld(true)
	if said := (&Handler{}).devyreFolderSaid(gin.H{}, true); said["auth_folder_unlocked"] != true {
		t.Fatalf("listed %v, want the folder unlocked", said)
	}
	if said := (&Handler{}).devyreFolderSaid(gin.H{}, false); said["auth_folder_unlocked"] != nil {
		t.Fatalf("the /v0 listing says it: %v", said)
	}
}

// Anvil sends the same key for an address (its router/management.ts routerAccountKey).
func TestDevyreAnAccountsKeyIsAnvils(t *testing.T) {
	if key := devyreAccountKey("ada@example.com"); key != "b5fc85e55755f9e0" {
		t.Fatalf("key %q, want Anvil's", key)
	}
}

// Since when the token endpoint refuses its refreshes with one 4xx, as its file keeps it, is listed
// (round 14 of Anvil's convenience audit, A/B's F2): a supervising app offers a new sign-in once
// it has lasted for hours with the access token run out.
func TestDevyreTheListingSaysSinceWhenItsRefreshesAreRefused(t *testing.T) {
	entry := gin.H{}
	devyreAddSignIn(entry, &coreauth.Auth{Provider: "claude", Metadata: map[string]any{
		"access_token": "a", "refresh_token": "r", "expired": "2026-12-06T08:00:00Z",
		// As a token file read back gives it: a JSON number.
		coreauth.MetadataRefreshRefused: map[string]any{
			"status": float64(403), "since": "2026-12-06T02:00:00Z", "last": "2026-12-06T07:45:00Z", "refusal": "a1b2c3d4e5f6",
		},
	}})
	refused, ok := entry["sign_in"].(gin.H)["refresh_refused"].(gin.H)
	if !ok || refused["status"] != 403 || !refused["since"].(time.Time).Equal(time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC)) ||
		!refused["last"].(time.Time).Equal(time.Date(2026, 12, 6, 7, 45, 0, 0, time.UTC)) || refused["refusal"] != "a1b2c3d4e5f6" {
		t.Fatalf("refresh_refused %v, want the file's run of 403s from 02:00 to 07:45, its words' digest", entry["sign_in"].(gin.H)["refresh_refused"])
	}
	// One a build before kept, its start alone: one refusal at its start, of no words.
	entry = gin.H{}
	devyreAddSignIn(entry, &coreauth.Auth{Provider: "claude", Metadata: map[string]any{
		"access_token": "a", "refresh_token": "r",
		coreauth.MetadataRefreshRefused: map[string]any{"status": float64(403), "since": "2026-12-06T02:00:00Z"},
	}})
	refused = entry["sign_in"].(gin.H)["refresh_refused"].(gin.H)
	if !refused["last"].(time.Time).Equal(refused["since"].(time.Time)) || refused["refusal"] != "" {
		t.Fatalf("refresh_refused %v, want its latest at its start, no words", refused)
	}
	entry = gin.H{}
	devyreAddSignIn(entry, &coreauth.Auth{Provider: "claude", Metadata: map[string]any{"access_token": "a", "refresh_token": "r"}})
	if _, said := entry["sign_in"].(gin.H)["refresh_refused"]; said {
		t.Fatal("a sign-in whose refreshes are not refused lists a refusal")
	}
}
