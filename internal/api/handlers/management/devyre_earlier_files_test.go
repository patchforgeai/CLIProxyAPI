package management

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	devyreEarlierAddress   = "xo@icloud.com"
	devyreEarlierWorkspace = "4f1c2b9e-0d7a-4c5e-9b1f-2a3d4e5f6a7b"
	devyreEarlierTeam      = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
)

// devyreChatGPTExchange answers a code exchange as codex.CodexAuth does: the account's ID,
// address and plan read from the ID token it gives.
type devyreChatGPTExchange struct {
	plan string
}

func (f *devyreChatGPTExchange) GenerateAuthURL(state string, pkceCodes *codex.PKCECodes) (string, error) {
	return "https://auth.example.test/oauth?state=" + state, nil
}

func (f *devyreChatGPTExchange) ExchangeCodeForTokens(ctx context.Context, code string, pkceCodes *codex.PKCECodes) (*codex.CodexAuthBundle, error) {
	claims, errMarshal := json.Marshal(map[string]any{
		"email":                       devyreEarlierAddress,
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": devyreEarlierWorkspace, "chatgpt_plan_type": f.plan},
	})
	if errMarshal != nil {
		return nil, errMarshal
	}
	idToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims) + "."
	parsed, errParse := codex.ParseJWTToken(idToken)
	if errParse != nil {
		return nil, errParse
	}
	return &codex.CodexAuthBundle{
		TokenData: codex.CodexTokenData{
			IDToken:      idToken,
			AccessToken:  "access-" + code,
			RefreshToken: "refresh-" + code,
			AccountID:    parsed.GetAccountID(),
			Email:        parsed.GetUserEmail(),
			PlanType:     parsed.GetPlanType(),
			Expire:       time.Now().Add(time.Hour).Format(time.RFC3339),
		},
		LastRefresh: time.Now().Format(time.RFC3339),
	}, nil
}

func (f *devyreChatGPTExchange) CreateTokenStorage(bundle *codex.CodexAuthBundle) *codex.CodexTokenStorage {
	return codex.NewCodexAuth(nil).CreateTokenStorage(bundle)
}

func devyreEarlierFileName(address, accountID, plan string) string {
	return codex.CredentialFileName(address, plan, codex.AccountHash(accountID), true)
}

func devyreWriteEarlierFile(t *testing.T, dir, name string, fields map[string]any) string {
	t.Helper()
	if errMkdir := os.MkdirAll(dir, 0o700); errMkdir != nil {
		t.Fatal(errMkdir)
	}
	raw, errMarshal := json.Marshal(fields)
	if errMarshal != nil {
		t.Fatal(errMarshal)
	}
	path := filepath.Join(dir, name)
	if errWrite := os.WriteFile(path, raw, 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	return path
}

func devyreStillThere(t *testing.T, path string) bool {
	t.Helper()
	_, errStat := os.Stat(path)
	if errStat != nil && !os.IsNotExist(errStat) {
		t.Fatal(errStat)
	}
	return errStat == nil
}

// Through the management route's ChatGPT sign-in: the account signed in after its plan changed
// is saved under the new plan, and its files under the earlier plan and a legacy name go, while the
// address in another workspace stays.
func TestDevyreEarlierFilesGoAsTheOAuthRouteSavesAChatGPTSignIn(t *testing.T) {
	original := newCodexOAuthService
	newCodexOAuthService = func(cfg *config.Config) codexOAuthService { return &devyreChatGPTExchange{plan: "prolite"} }
	defer func() { newCodexOAuthService = original }()

	authDir := filepath.Join(t.TempDir(), "auths")
	pro := devyreWriteEarlierFile(t, authDir, devyreEarlierFileName(devyreEarlierAddress, devyreEarlierWorkspace, "pro"), map[string]any{
		"type": "codex", "email": devyreEarlierAddress, "account_id": devyreEarlierWorkspace, "plan_type": "pro",
		"access_token": "spent-pro", "refresh_token": "spent-pro", "note": "set on the pro file",
	})
	legacy := devyreWriteEarlierFile(t, authDir, codex.CredentialFileName(devyreEarlierAddress, "plus", "", true), map[string]any{
		"type": "codex", "email": devyreEarlierAddress, "account_id": devyreEarlierWorkspace, "access_token": "spent-plus",
	})
	team := devyreWriteEarlierFile(t, authDir, devyreEarlierFileName(devyreEarlierAddress, devyreEarlierTeam, "team"), map[string]any{
		"type": "codex", "email": devyreEarlierAddress, "account_id": devyreEarlierTeam, "access_token": "team",
	})

	gin.SetMode(gin.TestMode)
	handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	router := gin.New()
	router.GET("/codex-auth-url", handler.RequestCodexToken)
	state := requestCodexTokenState(t, router)
	defer CompleteOAuthSession(state)
	if _, errWrite := WriteOAuthCallbackFileForPendingSession(authDir, "codex", state, "fresh", ""); errWrite != nil {
		t.Fatal(errWrite)
	}
	waitForOAuthSessionDone(t, state)
	if _, status, _, _, completed, _ := GetOAuthSessionDetails(state); !completed || status != "" {
		t.Fatalf("the sign-in ended %q, completed %v", status, completed)
	}

	saved := filepath.Join(authDir, devyreEarlierFileName(devyreEarlierAddress, devyreEarlierWorkspace, "prolite"))
	raw, errRead := os.ReadFile(saved)
	if errRead != nil {
		t.Fatal(errRead)
	}
	var fields map[string]any
	if errUnmarshal := json.Unmarshal(raw, &fields); errUnmarshal != nil {
		t.Fatal(errUnmarshal)
	}
	if fields["access_token"] != "access-fresh" || fields["account_id"] != devyreEarlierWorkspace || fields["note"] != "set on the pro file" {
		t.Errorf("the new file holds %v", fields)
	}
	for path, kept := range map[string]bool{pro: false, legacy: false, team: true} {
		if devyreStillThere(t, path) != kept {
			t.Errorf("%s kept = %v, want %v", filepath.Base(path), !kept, kept)
		}
	}
}

// devyreUndeletableStore saves to its folder and removes nothing.
type devyreUndeletableStore struct {
	*sdkAuth.FileTokenStore
}

func (devyreUndeletableStore) Delete(context.Context, string) error {
	return errors.New("access denied")
}

// The management routes' save says when an earlier file of the account could not be removed, and
// keeps the new file saved.
func TestDevyreEarlierFilesThatCannotBeRemovedFailTheSave(t *testing.T) {
	authDir := t.TempDir()
	pro := devyreWriteEarlierFile(t, authDir, devyreEarlierFileName(devyreEarlierAddress, devyreEarlierWorkspace, "pro"), map[string]any{
		"type": "codex", "email": devyreEarlierAddress, "account_id": devyreEarlierWorkspace, "access_token": "spent-pro",
	})
	name := devyreEarlierFileName(devyreEarlierAddress, devyreEarlierWorkspace, "prolite")
	record := &coreauth.Auth{
		ID:       name,
		FileName: name,
		Provider: "codex",
		Storage:  &codex.CodexTokenStorage{Email: devyreEarlierAddress, AccountID: devyreEarlierWorkspace, AccessToken: "fresh", PlanType: "prolite"},
		Metadata: map[string]any{"email": devyreEarlierAddress, "account_id": devyreEarlierWorkspace, "plan_type": "prolite"},
	}

	h := NewHandler(&config.Config{AuthDir: authDir}, "", nil)
	h.tokenStore = devyreUndeletableStore{FileTokenStore: sdkAuth.NewFileTokenStore()}
	savedPath, errSave := h.saveTokenRecord(context.Background(), record)
	if errSave == nil || !strings.Contains(errSave.Error(), "earlier files failed") {
		t.Fatalf("error = %v, want the failed removal", errSave)
	}
	if want := filepath.Join(authDir, name); savedPath != want || !devyreStillThere(t, want) {
		t.Fatalf("saved at %q, want the new file %s kept", savedPath, want)
	}
	if !devyreStillThere(t, pro) {
		t.Fatal("the earlier file went")
	}
}
