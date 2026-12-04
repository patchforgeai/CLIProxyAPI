package management

import (
	"bytes"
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
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authseal"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyre: a long-lived Claude token carried to the account's other computers (devyre_carry.go).
// Every token here is made up.

func init() {
	// No test reaches Anthropic: a carried token checks out as working unless a test says otherwise
	// (devyreCarryChecks).
	devyreCheckCarriedToken = func(context.Context, *Handler, string, string, string) (int, tokenrefresh.Kind) {
		return http.StatusOK, ""
	}
}

// devyreCarryChecks has every carried token's check answer status and ended, and counts the
// checks made.
func devyreCarryChecks(t *testing.T, status int, ended tokenrefresh.Kind) *int {
	t.Helper()
	checks := 0
	previous := devyreCheckCarriedToken
	devyreCheckCarriedToken = func(context.Context, *Handler, string, string, string) (int, tokenrefresh.Kind) {
		checks++
		return status, ended
	}
	t.Cleanup(func() { devyreCheckCarriedToken = previous })
	return &checks
}

const (
	devyreCarryAccount = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	devyreCarryOrg     = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

// devyreSealed runs the test as a router whose token files are sealed (`-auth-files-key-stdin`),
// the only one that gives a long-lived token out or takes one.
func devyreSealed(t *testing.T) {
	t.Helper()
	if err := authseal.SetKey(bytes.Repeat([]byte{7}, authseal.KeySize)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authseal.SetKey(nil) })
}

// devyreCarryFileName is the file name ada's credential has on every computer.
func devyreCarryFileName() string {
	return claude.CredentialFileName("ada@example.com", devyreCarryOrg, devyreCarryAccount)
}

// devyreCarryMetadata is a long-lived token file's metadata, made at madeAt with token.
func devyreCarryMetadata(token string, madeAt time.Time) map[string]any {
	return map[string]any{
		"type": "claude", "access_token": token, coreauth.MetadataLongLived: true,
		coreauth.MetadataRevocationToken: token + "-grant", "scope": claude.LongLivedScope,
		"email": "ada@example.com", "account_uuid": devyreCarryAccount, "organization_uuid": devyreCarryOrg,
		"expired":                     time.Now().Add(300 * 24 * time.Hour).UTC().Format(time.RFC3339),
		coreauth.MetadataSignInEndsAt: time.Now().Add(300 * 24 * time.Hour).UTC().Format(time.RFC3339),
		coreauth.MetadataSignedInAt:   claude.SignedInAtText(madeAt),
		"profile_plan":                map[string]any{"account": map[string]any{"has_claude_max": true}},
	}
}

// devyreCarryCall sends one request to a handler and reads its JSON answer.
func devyreCarryCall(t *testing.T, handle func(*gin.Context), method, target string, body any) (int, map[string]any) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	var reader *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(method, target, reader)
	ctx.Request.Header.Set("Content-Type", "application/json")
	handle(ctx)
	answer := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &answer)
	return rec.Code, answer
}

// The router gives out a long-lived token that serves, as the account's other computers take it,
// and nothing else: no refresh token, no device identity, no state of this computer's.
func TestDevyreALongLivedTokenIsGivenToCarryAndNothingElse(t *testing.T) {
	devyreSealed(t)
	authDir := t.TempDir()
	name := devyreCarryFileName()
	made := time.Now().Add(-time.Hour)
	manager := devyreLongLivedFile(t, authDir, name, devyreCarryMetadata("devyre-test-carried", made))
	devyreLongLivedFileIn(t, manager, authDir, "claude-four-weeks@example.com.json", map[string]any{
		"type": "claude", "access_token": "a", "refresh_token": "r", "email": "four-weeks@example.com",
		"expired": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	ended := devyreCarryMetadata("devyre-test-ended", made)
	ended[coreauth.MetadataSignInEnded] = map[string]any{"reason": "revoked", "at": time.Now().UTC().Format(time.RFC3339)}
	devyreLongLivedFileIn(t, manager, authDir, "claude-ended@example.com.json", ended)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)

	status, answer := devyreCarryCall(t, h.DevyreCarryOut, http.MethodGet, "/v8/management/credentials/carry?name="+url.QueryEscape(name), nil)
	carried, _ := answer["carry"].(map[string]any)
	if status != http.StatusOK || carried["access_token"] != "devyre-test-carried" || carried["made_at"] != claude.SignedInAtText(made) ||
		carried["name"] != name || carried["revocation_token"] != "devyre-test-carried-grant" || carried["scope"] != claude.LongLivedScope {
		t.Fatalf("%d %v, want the token, when it was made, its name, grant and scope", status, answer)
	}
	raw, _ := json.Marshal(answer)
	for _, kept := range []string{"refresh_token", claude.ClaudeDeviceIDsMetadataKey, "sign_in_ended", "api_refused_since"} {
		if strings.Contains(string(raw), kept) {
			t.Fatalf("carried %s, want no %s", raw, kept)
		}
	}
	for target, want := range map[string]int{
		"claude-four-weeks@example.com.json": http.StatusConflict,
		"claude-ended@example.com.json":      http.StatusConflict,
		"claude-none@example.com.json":       http.StatusNotFound,
	} {
		if status, _ := devyreCarryCall(t, h.DevyreCarryOut, http.MethodGet, "/v8/management/credentials/carry?name="+url.QueryEscape(target), nil); status != want {
			t.Fatalf("%s: %d, want %d", target, status, want)
		}
	}
}

// A token carried here is kept as this router's own sign-in keeps one: under the name its
// identity and address make, marked carried in, with this computer's own device identity, listed
// with when it was made. The same token again is held; an older one is refused while a newer one
// serves here; a newer one replaces it, the token it replaces held for the account's other
// computers until released, then ended.
func TestDevyreACarriedTokenIsKeptAndTheNewerSignInWins(t *testing.T) {
	devyreSealed(t)
	t.Setenv("MANAGEMENT_PASSWORD", "")
	var ended []string
	previous := devyreRevokeLongLived
	devyreRevokeLongLived = func(_ context.Context, _ *Handler, token *devyreLongLivedToken) claude.RevokeOutcome {
		ended = append(ended, token.accessToken)
		return claude.RevokeEnded
	}
	t.Cleanup(func() { devyreRevokeLongLived = previous })

	authDir := t.TempDir()
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	store := &memoryAuthStore{}
	h.tokenStore = store
	name := devyreCarryFileName()
	made := time.Now().Add(-2 * time.Hour)
	carry := func(token string, at time.Time, edit func(map[string]any)) (int, map[string]any) {
		metadata := devyreCarryMetadata(token, at)
		body := map[string]any{
			"made_at": metadata[coreauth.MetadataSignedInAt], "access_token": token,
			"revocation_token": token + "-grant", "expired": metadata["expired"],
			"ends_at": metadata[coreauth.MetadataSignInEndsAt], "scope": claude.LongLivedScope,
			"email": "ada@example.com", "account_uuid": devyreCarryAccount, "organization_uuid": devyreCarryOrg,
		}
		if edit != nil {
			edit(body)
		}
		return devyreCarryCall(t, h.DevyreCarryIn, http.MethodPost, "/v8/management/credentials/carry", map[string]any{"carry": body})
	}

	// Refused: anything that is no long-lived token of a named account.
	for label, edit := range map[string]func(map[string]any){
		"a login's scope":        func(body map[string]any) { body["scope"] = "user:profile user:inference" },
		"no account":             func(body map[string]any) { delete(body, "account_uuid") },
		"another name":           func(body map[string]any) { body["name"] = "claude-0a1b2c3d-zoe@example.com.json" },
		"a token that ran out":   func(body map[string]any) { body["expired"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339) },
		"no time it was made at": func(body map[string]any) { body["made_at"] = "soon" },
	} {
		if status, answer := carry("devyre-test-carried", made, edit); status != http.StatusBadRequest {
			t.Fatalf("%s: %d %v, want 400", label, status, answer)
		}
	}
	if len(store.items) != 0 {
		t.Fatalf("kept %d files of refused tokens", len(store.items))
	}

	status, answer := carry("devyre-test-carried", made, nil)
	if status != http.StatusOK || answer["status"] != "carried" || answer["name"] != name {
		t.Fatalf("%d %v, want it kept under the account's name", status, answer)
	}
	saved := store.items[name]
	storage, _ := saved.Storage.(*claude.ClaudeTokenStorage)
	if storage == nil || storage.AccessToken != "devyre-test-carried" || !storage.SetupToken || storage.RefreshToken != "" ||
		!storage.CarriedIn || storage.SignedInAt != claude.SignedInAtText(made) || len(storage.DeviceIDs) != 1 || saved.Metadata[coreauth.MetadataCarriedIn] != true {
		t.Fatalf("kept %+v %v, want a long-lived token carried in, when it was made and a device of its own", storage, saved.Metadata)
	}
	fileJSON, _ := json.Marshal(storage)
	if strings.Contains(string(fileJSON), `"refresh_token":"devyre`) {
		t.Fatalf("token file %s holds a refresh token", fileJSON)
	}

	// As the watcher loads it: listed carried in, with when it was made.
	held := devyreCarryMetadata("devyre-test-carried", made)
	held[coreauth.MetadataCarriedIn] = true
	devyreLongLivedFileIn(t, manager, authDir, name, held)
	entry := gin.H{}
	cur, _ := manager.GetByID(name)
	devyreAddSignIn(entry, cur)
	signIn := entry["sign_in"].(gin.H)
	if signIn["carried_in"] != true || signIn["made_at"] != claude.SignedInAtText(made) || signIn["long_lived"] != true {
		t.Fatalf("listed %v, want carried in, long-lived, with when it was made", signIn)
	}

	// The same token again: held, nothing written.
	delete(store.items, name)
	if status, answer := carry("devyre-test-carried", made, nil); status != http.StatusOK || answer["status"] != "held" || len(store.items) != 0 {
		t.Fatalf("the same token: %d %v, want held and nothing written", status, answer)
	}
	// An older one: this computer's newer sign-in is kept.
	if status, answer := carry("devyre-test-older", made.Add(-time.Hour), nil); status != http.StatusConflict || answer["error"] != "newer_held" {
		t.Fatalf("an older token: %d %v, want newer_held", status, answer)
	}
	// A newer one replaces it, checked once with the API first; the one it replaces, carried here, is
	// held for the other computers in the ledger, outside the file.
	checks := devyreCarryChecks(t, http.StatusOK, "")
	// Asked on the models of the account it would replace (round 9 of Anvil's convenience audit, F5).
	var checkedFor []string
	counted := devyreCheckCarriedToken
	devyreCheckCarriedToken = func(ctx context.Context, h *Handler, account, proxyURL, token string) (int, tokenrefresh.Kind) {
		checkedFor = append(checkedFor, account)
		return counted(ctx, h, account, proxyURL, token)
	}
	newer := made.Add(time.Hour)
	if status, answer := carry("devyre-test-newer", newer, nil); status != http.StatusOK || answer["status"] != "carried" || *checks != 1 {
		t.Fatalf("a newer token: %d %v after %d checks, want it checked once and kept", status, answer, *checks)
	}
	if len(checkedFor) != 1 || checkedFor[0] != name {
		t.Fatalf("checked for %v, want the credential it replaces (%s)", checkedFor, name)
	}
	if replaced := devyreReplacedTokensOf(store.items[name]); len(replaced) != 0 {
		t.Fatalf("the file keeps %+v, want the replaced token held in the ledger alone", replaced)
	}
	listed, _ := h.devyreFolderSaid(gin.H{}, true)["held_tokens"].([]gin.H)
	if len(listed) != 1 || listed[0]["name"] != name || listed[0]["made_at"] != claude.SignedInAtText(made) ||
		listed[0]["digest"] != coreauth.CarriedTokenDigest("devyre-test-carried") || listed[0]["released"] != nil {
		t.Fatalf("listed held_tokens %v, want the replaced token by its name, making and digest", listed)
	}
	raw, _ := json.Marshal(listed)
	if strings.Contains(string(raw), "devyre-test-carried") {
		t.Fatalf("the listing %s holds a token", raw)
	}
	h.devyreSettleReplacedTokens(context.Background(), time.Now().Add(time.Hour))
	if len(ended) != 0 {
		t.Fatalf("ended %v while held for the other computers", ended)
	}
	// Released: ended once ten minutes from its replacement have passed.
	status, answer = devyreCarryCall(t, h.DevyreCarryRelease, http.MethodPost, "/v8/management/credentials/carry/release",
		map[string]any{"name": name, "made_at": claude.SignedInAtText(made), "digest": coreauth.CarriedTokenDigest("devyre-test-carried")})
	if status != http.StatusOK || answer["released"] != float64(1) {
		t.Fatalf("release: %d %v, want one released", status, answer)
	}
	h.devyreSettleReplacedTokens(context.Background(), time.Now().Add(devyreReplacedTokenGrace-time.Minute))
	if len(ended) != 0 {
		t.Fatalf("ended %v within its grace", ended)
	}
	h.devyreSettleReplacedTokens(context.Background(), time.Now().Add(devyreReplacedTokenGrace+time.Minute))
	if len(ended) != 1 || ended[0] != "devyre-test-carried" {
		t.Fatalf("ended %v, want the released token once", ended)
	}
	if listed := h.devyreFolderSaid(gin.H{}, true)["held_tokens"]; listed != nil {
		t.Fatalf("still listed %v once ended", listed)
	}
}

// A replaced token held for the account's other computers (it was given to one) is ended at the
// backstop all the same when no word comes (an app that never says), 30 days after it was replaced.
func TestDevyreAHeldTokenIsEndedAtTheBackstop(t *testing.T) {
	var ended []string
	previous := devyreRevokeLongLived
	devyreRevokeLongLived = func(_ context.Context, _ *Handler, token *devyreLongLivedToken) claude.RevokeOutcome {
		ended = append(ended, token.accessToken)
		return claude.RevokeEnded
	}
	t.Cleanup(func() { devyreRevokeLongLived = previous })
	authDir := t.TempDir()
	name := devyreCarryFileName()
	made := time.Now().Add(-time.Hour)
	given := devyreCarryMetadata("devyre-test-old", made)
	given[coreauth.MetadataCarriedOut] = true
	manager := devyreLongLivedFile(t, authDir, name, given)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	now := time.Now()
	record := &coreauth.Auth{ID: name, Provider: "claude", FileName: name, Metadata: devyreCarryMetadata("devyre-test-new", now)}
	h.devyreKeepReplacedTokens(record, name, "devyre-test-new", false, "", now)
	if _, err := manager.Update(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	h.devyreSettleReplacedTokens(context.Background(), now.Add(devyreReplacedHeldFor-time.Hour))
	if len(ended) != 0 {
		t.Fatalf("ended %v before the backstop", ended)
	}
	h.devyreSettleReplacedTokens(context.Background(), now.Add(devyreReplacedHeldFor+time.Minute))
	if len(ended) != 1 || ended[0] != "devyre-test-old" {
		t.Fatalf("ended %v, want the held token at the backstop", ended)
	}
}

// A sign-in of four weeks here (it renews), or one ended here, gives way to a long-lived token
// carried in, which ends its renewals: the person's choices of the account here are kept.
func TestDevyreACarriedTokenReplacesASignInThatRenews(t *testing.T) {
	devyreSealed(t)
	authDir := t.TempDir()
	name := devyreCarryFileName()
	fourWeeks := map[string]any{
		"type": "claude", "access_token": "a", "refresh_token": "devyre-test-refresh", "email": "ada@example.com",
		"account_uuid": devyreCarryAccount, "organization_uuid": devyreCarryOrg, "disabled": true,
		"expired": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	manager := devyreLongLivedFile(t, authDir, name, fourWeeks)
	// The file as the router keeps it (the person turned the account off here).
	raw, _ := json.Marshal(fourWeeks)
	if err := os.WriteFile(filepath.Join(authDir, name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	store := &memoryAuthStore{}
	h.tokenStore = store
	metadata := devyreCarryMetadata("devyre-test-carried", time.Now().Add(-time.Hour))
	status, answer := devyreCarryCall(t, h.DevyreCarryIn, http.MethodPost, "/v8/management/credentials/carry", map[string]any{"carry": map[string]any{
		"made_at": metadata[coreauth.MetadataSignedInAt], "access_token": "devyre-test-carried",
		"expired": metadata["expired"], "ends_at": metadata[coreauth.MetadataSignInEndsAt], "scope": claude.LongLivedScope,
		"email": "ada@example.com", "account_uuid": devyreCarryAccount, "organization_uuid": devyreCarryOrg,
	}})
	if status != http.StatusOK || answer["status"] != "carried" {
		t.Fatalf("%d %v, want the four-week sign-in replaced", status, answer)
	}
	saved := store.items[name]
	storage := saved.Storage.(*claude.ClaudeTokenStorage)
	if storage.RefreshToken != "" || !saved.Disabled {
		t.Fatalf("kept %+v disabled %v, want no refresh token and the account still turned off", storage, saved.Disabled)
	}
}

// What another computer holding the same token found is the token's here too: ended (nothing sends
// it again, listed ended) or held for its account's terms; never another token's.
func TestDevyreWhatAnotherComputerFoundOfTheTokenReachesThisOne(t *testing.T) {
	authDir := t.TempDir()
	name := devyreCarryFileName()
	made := time.Now().Add(-time.Hour)
	manager := devyreLongLivedFile(t, authDir, name, devyreCarryMetadata("devyre-test-carried", made))
	devyreLongLivedFileIn(t, manager, authDir, "claude-terms@example.com.json", devyreCarryMetadata("devyre-test-terms", made))
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	refuse := func(target string, at time.Time, refusal string) (int, map[string]any) {
		return devyreCarryCall(t, h.DevyreCarryRefused, http.MethodPost, "/v8/management/credentials/carry/refused", map[string]any{
			"name": target, "made_at": claude.SignedInAtText(at), "refusal": refusal,
			"since": time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano), "answer": "OAuth token has been revoked",
		})
	}
	if status, answer := refuse(name, made.Add(time.Second), "revoked"); status != http.StatusConflict || answer["error"] != "another_token" {
		t.Fatalf("another token's: %d %v, want another_token", status, answer)
	}
	if status, answer := refuse(name, made, "revoked"); status != http.StatusOK || answer["status"] != "ended" {
		t.Fatalf("revoked elsewhere: %d %v, want ended", status, answer)
	}
	cur, _ := manager.GetByID(name)
	entry := gin.H{}
	devyreAddSignIn(entry, cur)
	if signIn := entry["sign_in"].(gin.H); signIn["state"] != "ended" || signIn["reason"] != "revoked" || !coreauth.HasUnauthorizedAuthFailure(cur) {
		t.Fatalf("listed %v, want ended as revoked and nothing routed to it", signIn)
	}
	if status, answer := refuse(name, made, "revoked"); status != http.StatusOK || answer["status"] != "kept" {
		t.Fatalf("told again: %d %v, want kept", status, answer)
	}
	if status, answer := refuse("claude-terms@example.com.json", made, "terms"); status != http.StatusOK || answer["status"] != "held" {
		t.Fatalf("terms elsewhere: %d %v, want held", status, answer)
	}
	cur, _ = manager.GetByID("claude-terms@example.com.json")
	if since, _ := coreauth.TermsHeldSince(cur); since.IsZero() {
		t.Fatal("not held for its terms")
	}
}

// A removal as this computer leaves the account (`keep_token`) of a token carried here, which
// serves another computer of the account, asks nothing of Anthropic: the token is held, recorded.
func TestDevyreARemovalThatKeepsTheTokenEndsNothing(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	asked := 0
	previous := devyreRevokeLongLived
	devyreRevokeLongLived = func(context.Context, *Handler, *devyreLongLivedToken) claude.RevokeOutcome {
		asked++
		return claude.RevokeEnded
	}
	t.Cleanup(func() { devyreRevokeLongLived = previous })
	authDir := t.TempDir()
	name := devyreCarryFileName()
	carried := devyreCarryMetadata("devyre-test-carried", time.Now())
	carried[coreauth.MetadataCarriedIn] = true
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, carried))
	h.tokenStore = &memoryAuthStore{}
	status, answer := devyreCarryCall(t, h.DeleteAuthFile, http.MethodDelete, "/v8/management/credentials?keep_token=1&name="+url.QueryEscape(name), nil)
	if status != http.StatusOK || answer["long_lived_token"] != "held" || asked != 0 {
		t.Fatalf("%d %v after %d revocations, want the file gone and the token held", status, answer, asked)
	}
	if _, still := h.authManager.GetByID(name); still {
		t.Fatal("the credential is still held")
	}
}

// A router whose token files are not sealed at rest (one run without a supervisor's key) gives no
// token out and takes none, and its listing says nothing of sealing: a token carried to it would be
// kept in plaintext.
func TestDevyreAnUnsealedRouterCarriesNothing(t *testing.T) {
	authDir := t.TempDir()
	name := devyreCarryFileName()
	manager := devyreLongLivedFile(t, authDir, name, devyreCarryMetadata("devyre-test-carried", time.Now()))
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	if status, answer := devyreCarryCall(t, h.DevyreCarryOut, http.MethodGet, "/v8/management/credentials/carry?name="+url.QueryEscape(name), nil); status != http.StatusConflict || answer["error"] != "not_sealed" {
		t.Fatalf("given out: %d %v, want not_sealed", status, answer)
	}
	if status, answer := devyreCarryCall(t, h.DevyreCarryIn, http.MethodPost, "/v8/management/credentials/carry", map[string]any{"carry": map[string]any{}}); status != http.StatusConflict || answer["error"] != "not_sealed" {
		t.Fatalf("taken: %d %v, want not_sealed", status, answer)
	}
	if said := h.devyreFolderSaid(gin.H{}, true); said["auth_files_sealed"] != nil {
		t.Fatalf("listed %v, want nothing of sealing", said)
	}
	devyreSealed(t)
	if said := h.devyreFolderSaid(gin.H{}, true); said["auth_files_sealed"] != true {
		t.Fatalf("listed %v, want auth_files_sealed", said)
	}
	if said := h.devyreFolderSaid(gin.H{}, false); said["auth_files_sealed"] != nil {
		t.Fatalf("the v0 listing says %v", said)
	}
}
