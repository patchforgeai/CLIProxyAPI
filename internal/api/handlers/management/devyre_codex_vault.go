package management

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authdir"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authseal"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// An opt-in v8 login. The supervising app takes responsibility for renewal
// through its encrypted vault. A legacy client or standalone router stays local.
func devyreCodexVault(c *gin.Context) (string, bool) {
	if c.Request.URL.Path != "/v8/management/oauth/auth-url" {
		return "", true
	}
	v := c.Query("codex_vault")
	if v == "" {
		return "", true
	}
	if !devyreVaultAvailable(v) {
		c.JSON(http.StatusConflict, gin.H{"error": "vault unavailable"})
		return "", false
	}
	return v, true
}
func devyreVaultAvailable(v string) bool {
	if len(v) != 64 || !authseal.Enabled() || authdir.Unheld() {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

// Delegate before the first save, so neither a file watcher nor a forced
// refresh can ever spend this token. The sealed handoff survives a crash
// between the login and publication and is bound to the vault and access token.
func devyreDelegateCodex(vault string, storage *codex.CodexTokenStorage, metadata map[string]any) error {
	if vault == "" {
		return nil
	}
	if !devyreVaultAvailable(vault) || storage.RefreshToken == "" || storage.AccessToken == "" {
		return errors.New("cannot delegate renewal")
	}
	sealed, err := authseal.Seal(devyreHandoffName(vault, storage.AccessToken), []byte(storage.RefreshToken))
	if err != nil {
		return err
	}
	storage.RefreshToken = ""
	metadata["anvil_vault"] = vault
	metadata["anvil_handoff"] = string(sealed)
	return nil
}

func devyreHandoffName(vault, access string) string {
	return "vault-" + vault + "-" + devyreAccessStamp(access)
}

func devyreAccessStamp(access string) string {
	digest := sha256.Sum256([]byte(access))
	return hex.EncodeToString(digest[:])
}

// DevyreCodexVault opens a pending handoff or exchanges one refresh token.
// Only the authenticated management channel carries these fields. No
// upstream error, token or response body is logged or put into a refusal.
func (h *Handler) DevyreCodexVault(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req struct {
		Name    string                   `json:"name"`
		Replace *codex.CodexTokenStorage `json:"replace"`
		Vault   string                   `json:"vault"`
		Handoff string                   `json:"handoff"`
		Access  string                   `json:"access"`
		Refresh string                   `json:"refresh"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 128<<10)
	if err := c.ShouldBindJSON(&req); err != nil || !devyreVaultAvailable(req.Vault) {
		c.JSON(400, gin.H{"error": "invalid vault request"})
		return
	}
	if req.Replace != nil {
		if req.Access == "" || req.Refresh != "" || req.Handoff != "" || !h.devyreUpdateAccess(c, req.Name, req.Vault, req.Access, req.Replace) {
			c.JSON(409, gin.H{"error": "credential changed"})
			return
		}
		c.JSON(200, gin.H{"status": "applied"})
		return
	}
	if req.Handoff != "" && req.Access != "" && req.Refresh == "" {
		raw, err := authseal.Open(devyreHandoffName(req.Vault, req.Access), []byte(req.Handoff))
		if err != nil {
			c.JSON(409, gin.H{"error": "handoff refused"})
			return
		}
		c.JSON(200, gin.H{"refresh": string(raw)})
		return
	}
	if req.Refresh == "" || req.Handoff != "" || req.Access != "" || strings.ContainsAny(req.Refresh, " \r\n\t") {
		c.JSON(400, gin.H{"error": "invalid renewal"})
		return
	}
	auth := codex.NewCodexAuth(h.cfg)
	answer, err := auth.RefreshTokens(c.Request.Context(), "shared", req.Refresh)
	if err != nil {
		var failure *tokenrefresh.Failure
		switch {
		case errors.Is(err, tokenrefresh.ErrNotSent):
			c.JSON(200, gin.H{"status": "retry"})
		case errors.As(err, &failure) && failure.Kind.Terminal():
			c.JSON(200, gin.H{"status": "ended"})
		case errors.As(err, &failure) && (failure.Held || failure.Status == 429):
			c.JSON(200, gin.H{"status": "retry"})
		default:
			c.JSON(200, gin.H{"status": "uncertain"})
		}
		return
	}
	storage := &codex.CodexTokenStorage{Type: "codex"}
	auth.UpdateTokenStorage(storage, answer)
	if storage.RefreshToken == "" {
		storage.RefreshToken = req.Refresh
	}
	storage.LastRefresh = time.Now().UTC().Format(time.RFC3339Nano)
	c.JSON(200, gin.H{"status": "renewed", "credential": storage})
}

// Apply only to the exact delegated file that the caller read. Signing in again,
// changing accounts, or deleting the file wins over a late answer. Keep all
// user choices from the current file, never from another computer.
func (h *Handler) devyreUpdateAccess(c *gin.Context, name, vault, expected string, next *codex.CodexTokenStorage) bool {
	if isUnsafeAuthFileName(name) || !strings.HasSuffix(name, ".json") || next.Type != "codex" || next.RefreshToken != "" || next.AccessToken == "" || next.AccountID == "" || next.Email == "" || next.IDToken == "" {
		return false
	}
	h.devyreVaultMu.Lock()
	defer h.devyreVaultMu.Unlock()
	data, err := authseal.ReadFile(filepath.Join(h.cfg.AuthDir, name))
	var old map[string]any
	if err != nil || json.Unmarshal(data, &old) != nil || old["type"] != "codex" || old["anvil_vault"] != vault || old["access_token"] != expected || old["account_id"] != next.AccountID || old["email"] != next.Email || (old["refresh_token"] != nil && old["refresh_token"] != "") {
		return false
	}
	payload, err := json.Marshal(next)
	if err != nil {
		return false
	}
	var record map[string]any
	if json.Unmarshal(payload, &record) != nil {
		return false
	}
	for key, value := range old {
		if _, exists := record[key]; !exists && !coreauth.IsAuthTokenPayloadKey(key) {
			record[key] = value
		}
	}
	record["anvil_vault"] = vault
	raw, err := json.Marshal(record)
	return err == nil && h.writeAuthFile(c.Request.Context(), name, raw) == nil
}
