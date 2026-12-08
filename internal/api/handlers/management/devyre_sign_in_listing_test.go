package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func devyreListCredentials(t *testing.T, h *Handler, v8 bool) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	path := "/v0/management/auth-files"
	if v8 {
		path = "/v8/management/credentials"
		ctx.Set(ConfigV8ContextKey, true)
	}
	ctx.Request = httptest.NewRequest(http.MethodGet, path, nil)
	h.ListAuthFiles(ctx)
	var listing struct {
		Files []map[string]any `json:"files"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listing); err != nil || len(listing.Files) != 1 {
		t.Fatalf("listing: %v %s", err, rec.Body.String())
	}
	return listing.Files[0]
}

// devyre: the v8 credential listing says when each sign-in ends; the deprecated v0 one is
// left as upstream has it.
func TestDevyreTheV8ListingSaysWhenTheSignInEnds(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)
	if _, err := manager.Register(context.Background(), &coreauth.Auth{
		ID:         "claude-a@example.com.json",
		FileName:   "claude-a@example.com.json",
		Provider:   "claude",
		Attributes: map[string]string{"runtime_only": "true"},
		Metadata:   map[string]any{"email": "a@example.com", coreauth.MetadataSignInEndsAt: "2026-12-20T10:00:00Z"},
	}); err != nil {
		t.Fatal(err)
	}
	entry := devyreListCredentials(t, h, true)
	signIn, _ := entry["sign_in"].(map[string]any)
	if signIn["ends_at"] != "2026-12-20T10:00:00Z" {
		t.Fatalf("v8 sign_in = %#v", entry["sign_in"])
	}
	if entry := devyreListCredentials(t, h, false); entry["sign_in"] != nil {
		t.Fatalf("v0 lists sign_in: %#v", entry["sign_in"])
	}
}

func TestDevyreTheV8ListingSaysHowTheSignInStands(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)
	if _, err := manager.Register(context.Background(), &coreauth.Auth{
		ID:         "claude-a@example.com.json",
		FileName:   "claude-a@example.com.json",
		Provider:   "claude",
		Attributes: map[string]string{"runtime_only": "true"},
		Metadata: map[string]any{
			"email":        "a@example.com",
			"access_token": "not-a-real-token",
			"expired":      "2026-11-26T10:00:00Z",
			coreauth.MetadataSignInEnded: map[string]any{
				"reason": "ended", "answer": "invalid_grant: Refresh token expired", "at": "2026-11-26T06:05:04Z", "cause": "answer_lost",
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	signIn, _ := devyreListCredentials(t, h, true)["sign_in"].(map[string]any)
	if signIn["state"] != "ended" || signIn["reason"] != "ended" || signIn["cause"] != "answer_lost" || signIn["answer"] != "invalid_grant: Refresh token expired" ||
		signIn["since"] != "2026-11-26T06:05:04Z" || signIn["access_expires_at"] != "2026-11-26T10:00:00Z" {
		t.Fatalf("v8 sign_in = %#v", signIn)
	}
	if _, retried := signIn["next_try_at"]; retried {
		t.Fatalf("an ended sign-in lists a next try: %#v", signIn)
	}
	if signIn["renews"] != false {
		t.Fatalf("an ended sign-in is listed as renewed: %#v", signIn)
	}
}

func TestDevyreTheV8ListingSaysWhetherTheRouterRenewsTheToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)
	if _, err := manager.Register(context.Background(), &coreauth.Auth{
		ID: "claude-b@example.com.json", FileName: "claude-b@example.com.json", Provider: "claude",
		Attributes: map[string]string{"runtime_only": "true"},
		Metadata: map[string]any{
			"email": "b@example.com", "access_token": "not-a-real-token", "refresh_token": "not-a-real-refresh-token",
			"expired": "2026-11-26T10:00:00Z",
		},
	}); err != nil {
		t.Fatal(err)
	}
	signIn, _ := devyreListCredentials(t, h, true)["sign_in"].(map[string]any)
	if signIn["renews"] != true || signIn["state"] != nil {
		t.Fatalf("v8 sign_in = %#v, want renewed and fine", signIn)
	}
}

func TestDevyreTheV8ListingListsASignInWithNothingToSay(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)
	if _, err := manager.Register(context.Background(), &coreauth.Auth{
		ID: "claude-c@example.com.json", FileName: "claude-c@example.com.json", Provider: "claude",
		Attributes: map[string]string{"runtime_only": "true"},
		Metadata:   map[string]any{"email": "c@example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	if signIn, ok := devyreListCredentials(t, h, true)["sign_in"].(map[string]any); !ok || len(signIn) != 0 {
		t.Fatalf("v8 sign_in = %#v, want an empty object", signIn)
	}
}

// An access token the provider's API refused (a 401) is listed as retrying at the router's next
// try, since its first refusal, whatever its status text says (round 4's F1). One the router keeps
// meeting is refusing (coreauth's TestDevyreAnAPIRefusalTheRouterKeepsMeetingIsRefusingNeverEnded).
func TestDevyreTheV8ListingSaysAnAPIRefusalIsRetried(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)
	if _, err := manager.Register(context.Background(), &coreauth.Auth{
		ID: "claude-d@example.com.json", FileName: "claude-d@example.com.json", Provider: "claude",
		Attributes: map[string]string{"runtime_only": "true"},
		Metadata:   map[string]any{"email": "d@example.com", "access_token": "not-a-real-token", "refresh_token": "not-a-real-refresh-token"},
	}); err != nil {
		t.Fatal(err)
	}
	manager.MarkResult(context.Background(), coreauth.Result{
		AuthID: "claude-d@example.com.json", Provider: "claude",
		Success: false, Error: &coreauth.Error{HTTPStatus: http.StatusUnauthorized, Message: "authentication_error: the token was refused"},
	})
	entry := devyreListCredentials(t, h, true)
	signIn, _ := entry["sign_in"].(map[string]any)
	if entry["status_message"] != "unauthorized" || signIn["state"] != "retrying" || signIn["reason"] != "unauthorized" ||
		signIn["next_try_at"] == nil || signIn["since"] == nil || signIn["answer"] != "authentication_error: the token was refused" {
		t.Fatalf("listed status %v, sign_in %#v; want retrying at its next try, since the refusal", entry["status_message"], signIn)
	}
}

// limitedRefreshExecutor answers every refresh with a 429 of the token endpoint, its wait named by
// a Retry-After (said) or not.
type limitedRefreshExecutor struct {
	refreshRecordExecutor
	said bool
}

func (e *limitedRefreshExecutor) Refresh(context.Context, *coreauth.Auth) (*coreauth.Auth, error) {
	e.refreshCnt.Add(1)
	return nil, &tokenrefresh.Failure{Provider: e.provider, Kind: tokenrefresh.KindRateLimited, Status: http.StatusTooManyRequests, Wait: 30 * time.Minute, Said: e.said}
}

// A sign-in retrying on a 429 lists until when the provider asked to be left alone where its
// Retry-After named it, and nothing of the kind where it named none: its next try is then the
// router's own pause (round 17 of Anvil's convenience audit, A2's review: Anvil said "asked to wait
// until 10:42" of a time the provider never gave).
func TestDevyreTheV8ListingSaysUntilWhenTheProviderAskedToWait(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, said := range []bool{true, false} {
		tokenrefresh.Reset()
		manager := coreauth.NewManager(nil, nil, nil)
		manager.RegisterExecutor(&limitedRefreshExecutor{refreshRecordExecutor: refreshRecordExecutor{provider: "claude"}, said: said})
		h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)
		if _, err := manager.Register(context.Background(), &coreauth.Auth{
			ID: "claude-e@example.com.json", FileName: "claude-e@example.com.json", Provider: "claude",
			Status:     coreauth.StatusActive,
			Attributes: map[string]string{"runtime_only": "true"},
			Metadata: map[string]any{
				"email": "e@example.com", "access_token": "not-a-real-token", "refresh_token": "not-a-real-refresh-token",
				"expired": time.Now().Add(3 * time.Hour).Format(time.RFC3339),
			},
		}); err != nil {
			t.Fatal(err)
		}
		before := time.Now()
		_, _ = manager.ForceRefreshAuth(context.Background(), "claude-e@example.com.json")
		signIn, _ := devyreListCredentials(t, h, true)["sign_in"].(map[string]any)
		if signIn["state"] != "retrying" || signIn["reason"] != "rate_limited" {
			t.Fatalf("said %t: sign_in %#v, want retrying (rate_limited)", said, signIn)
		}
		asked, listed := signIn["asked_until"].(string)
		if !said {
			if listed {
				t.Fatalf("a wait the provider never named is listed as asked until %s", asked)
			}
			continue
		}
		at, err := time.Parse(time.RFC3339, asked)
		if want := before.Add(30 * time.Minute); err != nil || at.Before(want.Add(-2*time.Second)) || at.After(want.Add(2*time.Second)) {
			t.Fatalf("asked_until = %q, want half an hour from %s", asked, before.UTC())
		}
	}
	tokenrefresh.Reset()
}
