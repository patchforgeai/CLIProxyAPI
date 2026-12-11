package auth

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

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	devyreAddress   = "xo@icloud.com"
	devyreWorkspace = "4f1c2b9e-0d7a-4c5e-9b1f-2a3d4e5f6a7b"
	devyreTeam      = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
)

// devyreChatGPTSignIn is the record a ChatGPT sign-in of the CLI or the device flow makes
// (buildAuthRecord, which both end in), from a code exchange's answer as CodexAuth makes it.
func devyreChatGPTSignIn(t *testing.T, accountID, plan, accessToken string) *coreauth.Auth {
	t.Helper()
	claims, errMarshal := json.Marshal(map[string]any{
		"email":                       devyreAddress,
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": accountID, "chatgpt_plan_type": plan},
	})
	if errMarshal != nil {
		t.Fatal(errMarshal)
	}
	idToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims) + "."
	record, errBuild := NewCodexAuthenticator().buildAuthRecord(codex.NewCodexAuth(nil), &codex.CodexAuthBundle{
		TokenData: codex.CodexTokenData{
			IDToken:      idToken,
			AccessToken:  accessToken,
			RefreshToken: "refresh-" + accessToken,
			AccountID:    accountID,
			Email:        devyreAddress,
			PlanType:     plan,
			Expire:       time.Now().Add(time.Hour).Format(time.RFC3339),
		},
		LastRefresh: time.Now().Format(time.RFC3339),
	})
	if errBuild != nil {
		t.Fatal(errBuild)
	}
	return record
}

func devyreChatGPTFileName(address, accountID, plan string) string {
	return codex.CredentialFileName(address, plan, codex.AccountHash(accountID), true)
}

func devyreWriteTokenFile(t *testing.T, dir, name string, fields map[string]any, modified time.Time) string {
	t.Helper()
	raw, errMarshal := json.Marshal(fields)
	if errMarshal != nil {
		t.Fatal(errMarshal)
	}
	path := filepath.Join(dir, name)
	if errWrite := os.WriteFile(path, raw, 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	if errTimes := os.Chtimes(path, modified, modified); errTimes != nil {
		t.Fatal(errTimes)
	}
	return path
}

func devyreReadTokenFile(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, errRead := os.ReadFile(path)
	if errRead != nil {
		t.Fatal(errRead)
	}
	var fields map[string]any
	if errUnmarshal := json.Unmarshal(raw, &fields); errUnmarshal != nil {
		t.Fatal(errUnmarshal)
	}
	return fields
}

func devyreFileExists(t *testing.T, path string) bool {
	t.Helper()
	_, errStat := os.Stat(path)
	if errStat != nil && !os.IsNotExist(errStat) {
		t.Fatal(errStat)
	}
	return errStat == nil
}

// A ChatGPT account signed in again after its plan changed (pro to prolite) is saved under the
// new plan's name, and its files under the earlier plan and under a legacy name of its address
// go, their settings taken over, the newest's first; the address in another workspace and the
// workspace under another address stay.
func TestDevyreEarlierFilesGoAsAChatGPTSignInSavesTheAccount(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	pro := devyreWriteTokenFile(t, dir, devyreChatGPTFileName(devyreAddress, devyreWorkspace, "pro"), map[string]any{
		"type": "codex", "email": devyreAddress, "account_id": devyreWorkspace, "plan_type": "pro",
		"access_token": "spent-pro", "refresh_token": "spent-pro", "id_token": "spent-pro", "last_refresh": "2026-11-01T00:00:00Z",
		"note": "set on the pro file", "prefix": "mine",
		coreauth.MetadataSignInEnded: map[string]any{"at": "2026-12-01T00:00:00Z", "cause": "refresh_token_reused"},
	}, now.Add(-time.Hour))
	legacy := devyreWriteTokenFile(t, dir, codex.CredentialFileName(devyreAddress, "plus", "", true), map[string]any{
		"type": "codex", "email": devyreAddress, "account_id": devyreWorkspace, "plan_type": "plus",
		"access_token": "spent-plus", "note": "set on the plus file", "priority": float64(3),
	}, now.Add(-48*time.Hour))
	team := devyreWriteTokenFile(t, dir, devyreChatGPTFileName(devyreAddress, devyreTeam, "team"), map[string]any{
		"type": "codex", "email": devyreAddress, "account_id": devyreTeam, "access_token": "team",
	}, now.Add(-2*time.Hour))
	otherAddress := devyreWriteTokenFile(t, dir, devyreChatGPTFileName("yo@icloud.com", devyreWorkspace, "pro"), map[string]any{
		"type": "codex", "email": "yo@icloud.com", "account_id": devyreWorkspace, "access_token": "yo",
	}, now.Add(-2*time.Hour))

	store := NewFileTokenStore()
	mgr := NewManager(store, &dummyAuthenticator{provider: "codex", record: devyreChatGPTSignIn(t, devyreWorkspace, "prolite", "fresh")})
	_, savedPath, errLogin := mgr.Login(context.Background(), "codex", &config.Config{AuthDir: dir}, nil)
	if errLogin != nil {
		t.Fatal(errLogin)
	}
	if want := filepath.Join(dir, devyreChatGPTFileName(devyreAddress, devyreWorkspace, "prolite")); savedPath != want {
		t.Fatalf("saved at %s, want %s", savedPath, want)
	}
	for path, kept := range map[string]bool{pro: false, legacy: false, team: true, otherAddress: true} {
		if devyreFileExists(t, path) != kept {
			t.Errorf("%s kept = %v, want %v", filepath.Base(path), !kept, kept)
		}
	}

	saved := devyreReadTokenFile(t, savedPath)
	for key, want := range map[string]any{
		"access_token": "fresh", "refresh_token": "refresh-fresh", "account_id": devyreWorkspace, "plan_type": "prolite",
		"note": "set on the pro file", "prefix": "mine", "priority": float64(3), "disabled": false,
	} {
		if got := saved[key]; got != want {
			t.Errorf("%s = %#v, want %#v", key, got, want)
		}
	}
	if saved["last_refresh"] == "2026-11-01T00:00:00Z" || saved["id_token"] == "spent-pro" {
		t.Errorf("the sign-in took the earlier one's tokens: %v", saved)
	}
	if _, took := saved[coreauth.MetadataSignInEnded]; took {
		t.Errorf("the sign-in took the earlier one's end: %v", saved[coreauth.MetadataSignInEnded])
	}
}

// A sign-in under the name it already has keeps that file, its own settings first, and still
// replaces the account's file under another plan.
func TestDevyreEarlierFilesSpareTheSignInsOwnFile(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	own := devyreWriteTokenFile(t, dir, devyreChatGPTFileName(devyreAddress, devyreWorkspace, "prolite"), map[string]any{
		"type": "codex", "email": devyreAddress, "account_id": devyreWorkspace, "access_token": "spent", "note": "set on its own file",
	}, now.Add(-2*time.Hour))
	pro := devyreWriteTokenFile(t, dir, devyreChatGPTFileName(devyreAddress, devyreWorkspace, "pro"), map[string]any{
		"type": "codex", "email": devyreAddress, "account_id": devyreWorkspace, "access_token": "spent-pro", "note": "set on the pro file",
	}, now.Add(-time.Hour))

	mgr := NewManager(NewFileTokenStore(), &dummyAuthenticator{provider: "codex", record: devyreChatGPTSignIn(t, devyreWorkspace, "prolite", "fresh")})
	_, savedPath, errLogin := mgr.Login(context.Background(), "codex", &config.Config{AuthDir: dir}, nil)
	if errLogin != nil {
		t.Fatal(errLogin)
	}
	if savedPath != own {
		t.Fatalf("saved at %s, want its own file %s", savedPath, own)
	}
	if devyreFileExists(t, pro) {
		t.Error("the file under the earlier plan stayed")
	}
	saved := devyreReadTokenFile(t, own)
	if saved["access_token"] != "fresh" || saved["note"] != "set on its own file" {
		t.Errorf("its own file holds %v", saved)
	}

	// Signed in again with nothing else of the account stored, it keeps its file and removes nothing.
	mgr = NewManager(NewFileTokenStore(), &dummyAuthenticator{provider: "codex", record: devyreChatGPTSignIn(t, devyreWorkspace, "prolite", "fresher")})
	if _, savedPath, errLogin = mgr.Login(context.Background(), "codex", &config.Config{AuthDir: dir}, nil); errLogin != nil || savedPath != own {
		t.Fatalf("signed in again: %s %v", savedPath, errLogin)
	}
	if got := devyreReadTokenFile(t, own)["access_token"]; got != "fresher" {
		t.Fatalf("its own file holds %v", got)
	}
}

// devyreStubbornStore removes nothing, or saves nothing, as it is told.
type devyreStubbornStore struct {
	*FileTokenStore
	deleteFails bool
	saveFails   bool
	savesNone   bool
}

func (s *devyreStubbornStore) Save(ctx context.Context, auth *coreauth.Auth) (string, error) {
	switch {
	case s.saveFails:
		return "", errors.New("disk full")
	case s.savesNone:
		return "", nil
	}
	return s.FileTokenStore.Save(ctx, auth)
}

func (s *devyreStubbornStore) Delete(ctx context.Context, id string) error {
	if s.deleteFails {
		return errors.New("access denied")
	}
	return s.FileTokenStore.Delete(ctx, id)
}

// An earlier file that cannot be removed fails the sign-in, which says so, and the new file stays
// saved; one that was not saved removes nothing.
func TestDevyreEarlierFilesThatCannotBeRemovedFailTheSignIn(t *testing.T) {
	setUp := func(t *testing.T) (string, string) {
		dir := t.TempDir()
		pro := devyreWriteTokenFile(t, dir, devyreChatGPTFileName(devyreAddress, devyreWorkspace, "pro"), map[string]any{
			"type": "codex", "email": devyreAddress, "account_id": devyreWorkspace, "access_token": "spent-pro",
		}, time.Now().Add(-time.Hour))
		return dir, pro
	}
	login := func(dir string, store *devyreStubbornStore) (string, error) {
		mgr := NewManager(store, &dummyAuthenticator{provider: "codex", record: devyreChatGPTSignIn(t, devyreWorkspace, "prolite", "fresh")})
		_, savedPath, errLogin := mgr.Login(context.Background(), "codex", &config.Config{AuthDir: dir}, nil)
		return savedPath, errLogin
	}

	t.Run("a removal that fails", func(t *testing.T) {
		dir, pro := setUp(t)
		savedPath, errLogin := login(dir, &devyreStubbornStore{FileTokenStore: NewFileTokenStore(), deleteFails: true})
		if errLogin == nil || !strings.Contains(errLogin.Error(), "earlier files failed") || !strings.Contains(errLogin.Error(), "access denied") {
			t.Fatalf("error = %v, want the failed removal", errLogin)
		}
		if want := filepath.Join(dir, devyreChatGPTFileName(devyreAddress, devyreWorkspace, "prolite")); savedPath != want || !devyreFileExists(t, want) {
			t.Fatalf("saved at %q, want the new file %s kept", savedPath, want)
		}
		if !devyreFileExists(t, pro) {
			t.Fatal("the earlier file went")
		}
	})
	t.Run("a save that fails", func(t *testing.T) {
		dir, pro := setUp(t)
		if _, errLogin := login(dir, &devyreStubbornStore{FileTokenStore: NewFileTokenStore(), saveFails: true}); errLogin == nil {
			t.Fatal("a failed save passed")
		}
		if !devyreFileExists(t, pro) {
			t.Fatal("the earlier file went with nothing saved")
		}
	})
	t.Run("a save that wrote nothing", func(t *testing.T) {
		dir, pro := setUp(t)
		if _, errLogin := login(dir, &devyreStubbornStore{FileTokenStore: NewFileTokenStore(), savesNone: true}); errLogin == nil || !strings.Contains(errLogin.Error(), "not persisted") {
			t.Fatalf("error = %v, want nothing persisted", errLogin)
		}
		if !devyreFileExists(t, pro) {
			t.Fatal("the earlier file went with nothing saved")
		}
	})
}
