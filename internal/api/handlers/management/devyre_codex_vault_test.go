package management

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authseal"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestDevyreCodexVault(t *testing.T) {
	if err := authseal.SetKey(bytes.Repeat([]byte{11}, 32)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authseal.SetKey(nil) })
	vault := strings.Repeat("a", 64)
	storage := &codex.CodexTokenStorage{AccessToken: "fake-access", RefreshToken: "fake-renewal"}
	metadata := map[string]any{}
	if err := devyreDelegateCodex("", storage, metadata); err != nil || storage.RefreshToken == "" {
		t.Fatal("ordinary login changed")
	}
	if err := devyreDelegateCodex(vault, storage, metadata); err != nil {
		t.Fatal(err)
	}
	if storage.RefreshToken != "" {
		t.Fatal("a delegated sign-in can refresh by itself")
	}
	encoded, _ := json.Marshal(metadata)
	if bytes.Contains(encoded, []byte("fake-renewal")) {
		t.Fatal("unprotected renewal")
	}
	sealed := []byte(metadata["anvil_handoff"].(string))
	if raw, err := authseal.Open(devyreHandoffName(vault, storage.AccessToken), sealed); err != nil || string(raw) != "fake-renewal" {
		t.Fatal("handoff failed")
	}
	for _, name := range []string{devyreHandoffName(vault, "other"), devyreHandoffName(strings.Repeat("b", 64), storage.AccessToken)} {
		if _, err := authseal.Open(name, sealed); err == nil {
			t.Fatal("accepted another grant")
		}
	}
}

func TestDevyreCodexVaultCannotReplaceAnotherLogin(t *testing.T) {
	dir := t.TempDir()
	if err := authseal.SetKey(bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authseal.SetKey(nil) })
	vault := strings.Repeat("b", 64)
	name := "codex-account.json"
	path := filepath.Join(dir, name)
	initial := map[string]any{"type": "codex", "email": "user@example.test", "account_id": "team", "access_token": "first", "anvil_vault": vault, "anvil_handoff": "sealed", "disabled": true}
	raw, _ := json.Marshal(initial)
	if err := authseal.WriteFile(path, raw); err != nil {
		t.Fatal(err)
	}
	h := &Handler{cfg: &config.Config{}}
	h.cfg.AuthDir = dir
	for _, row := range []struct{ scope, expected, email, account string }{
		{vault, "stale", "user@example.test", "team"},
		{strings.Repeat("c", 64), "first", "user@example.test", "team"},
		{vault, "first", "another@example.test", "team"},
		{vault, "first", "user@example.test", "another"},
	} {
		args, _ := json.Marshal(gin.H{"vault": row.scope, "name": name, "access": row.expected, "replace": gin.H{"type": "codex", "email": row.email, "account_id": row.account, "access_token": "next", "id_token": "claims"}})
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v8/management/credentials/vault", bytes.NewReader(args))
		h.DevyreCodexVault(c)
		if w.Code != 409 {
			t.Fatalf("replacement status %d", w.Code)
		}
		if data, err := authseal.ReadFile(path); err != nil || !bytes.Equal(data, raw) {
			t.Fatal("changed an unrelated credential")
		}
	}
	// A subsequent ordinary sign-in must not inherit the previous vault binding.
	next := &coreauth.Auth{Provider: "codex"}
	coreauth.MergeExistingAuthMetadata(next, initial)
	if next.Metadata["anvil_vault"] != nil || next.Metadata["anvil_handoff"] != nil || !next.Disabled {
		t.Fatal("incorrect login inheritance")
	}
}
