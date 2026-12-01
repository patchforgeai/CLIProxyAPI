package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyre: a sign-in no loopback listener of this computer can catch (a phone signing in for it):
// Claude's own code page, whose code the caller hands on, and OpenAI's device code. Round 4 of
// Anvil's convenience audit, F4: the phone pasted the address of a page that failed to load.

func TestDevyreClaudeSignsInOnItsOwnCodePage(t *testing.T) {
	router, _ := devyreOAuthRouter(t)
	status, redirect, _ := devyreOAuthStart(t, router, "provider=claude&manual_redirect=1")
	if status != http.StatusOK || redirect != "https://platform.claude.com/oauth/code/callback" {
		t.Fatalf("manual_redirect: %d %q, want Claude's code page", status, redirect)
	}
	for _, query := range []string{
		"provider=claude&manual_redirect=yes",
		"provider=claude&manual_redirect=1&redirect_port=51234",
	} {
		if status, _, _ := devyreOAuthStart(t, router, query); status != http.StatusBadRequest {
			t.Fatalf("%s: %d, want 400", query, status)
		}
	}
}

func TestDevyreCodexSignsInByDeviceCode(t *testing.T) {
	startBefore, finishBefore := devyreStartCodexDevice, devyreFinishCodexDevice
	t.Cleanup(func() { devyreStartCodexDevice, devyreFinishCodexDevice = startBefore, finishBefore })
	entered := make(chan struct{})
	devyreStartCodexDevice = func(context.Context, *config.Config) (*sdkAuth.DevyreCodexDevice, error) {
		return &sdkAuth.DevyreCodexDevice{UserCode: "ABCD-1234", VerificationURL: "https://auth.openai.com/codex/device"}, nil
	}
	devyreFinishCodexDevice = func(ctx context.Context, _ *config.Config, device *sdkAuth.DevyreCodexDevice) (*coreauth.Auth, error) {
		select {
		case <-entered:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return &coreauth.Auth{
			ID: "codex-a@example.com-pro.json", FileName: "codex-a@example.com-pro.json", Provider: "codex",
			Metadata: map[string]any{"email": "a@example.com"},
		}, nil
	}
	router, _ := devyreOAuthRouter(t)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v8/management/oauth/auth-url?provider=codex&flow=device", nil))
	var answer struct {
		URL      string `json:"url"`
		State    string `json:"state"`
		Flow     string `json:"flow"`
		UserCode string `json:"user_code"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil || w.Code != http.StatusOK {
		t.Fatalf("device start: %d %s", w.Code, w.Body.String())
	}
	if answer.Flow != "device" || answer.UserCode != "ABCD-1234" || answer.URL != "https://auth.openai.com/codex/device" || answer.State == "" {
		t.Fatalf("device start answered %+v", answer)
	}
	if !IsOAuthSessionPending(answer.State, "codex") {
		t.Fatal("the device sign-in is not waiting")
	}
	close(entered)
	deadline := time.Now().Add(5 * time.Second)
	for IsOAuthSessionPending(answer.State, "codex") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if IsOAuthSessionPending(answer.State, "codex") {
		t.Fatal("the device sign-in did not finish once the code was entered")
	}

	// A start OpenAI refuses says so; another flow is refused.
	devyreStartCodexDevice = func(context.Context, *config.Config) (*sdkAuth.DevyreCodexDevice, error) {
		return nil, errors.New("codex device endpoint is unavailable (status 404)")
	}
	for query, want := range map[string]int{
		"provider=codex&flow=device": http.StatusBadGateway,
		"provider=codex&flow=other":  http.StatusBadRequest,
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v8/management/oauth/auth-url?"+query, nil))
		if w.Code != want {
			t.Fatalf("%s: %d, want %d", query, w.Code, want)
		}
	}
}
