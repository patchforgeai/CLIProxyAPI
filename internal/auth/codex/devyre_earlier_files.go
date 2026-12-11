package codex

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyre: a ChatGPT account's file is named for its workspace, its address and its plan
// (CredentialFileName), so a sign-in after its plan changed (pro to prolite) wrote the account
// under a new name and left the old file beside it: a second credential of the one account, its
// sign-in ended once OpenAI rotated its refresh token, listed signed out for good, and no sign-in
// could heal it, as each writes the plan's new name. FindEarlierCredentials finds those files, and
// a sign-in's save replaces them as it replaces a Claude seat's file under its legacy name
// (sdk/auth: TakeEarlierFiles, RemoveEarlierFiles).

// AccountHash is what a sign-in's file name carries of a ChatGPT workspace
// (codex-<hash>-<email>[-<plan>].json): the first 8 hex digits of the SHA-256 of its account ID,
// the ID token's chatgpt_account_id (JWTClaims.GetAccountID), which is also the file's account_id.
// Empty for no ID.
func AccountHash(accountID string) string {
	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(accountID))
	return hex.EncodeToString(digest[:])[:8]
}

// FindEarlierCredentials returns every stored ChatGPT credential that is the account target is,
// under another name. target must be named as a sign-in names it: for its address and the hash of
// its workspace, its account ID (its metadata's account_id, its storage's, or its ID token's).
// A credential is the same account when it is a ChatGPT one of the same address (its metadata's
// email, trimmed, in any case), named as a sign-in of that address names one, and of the same
// workspace for certain: its name carries the workspace's hash or its account_id is the workspace's
// ID, and neither names another. A name of the address alone (codex-<email>[-<plan>].json) is one
// only by its account_id. The address alone is never enough (one address in two workspaces is two
// accounts), and target's own file is never one.
func FindEarlierCredentials(ctx context.Context, store coreauth.Store, target *coreauth.Auth) ([]*coreauth.Auth, error) {
	if store == nil || target == nil || !isCodexProvider(target.Provider) {
		return nil, nil
	}
	email := targetEmail(target)
	accountID := targetAccountID(target)
	hash := AccountHash(accountID)
	targetName := credentialName(target)
	if email == "" || hash == "" || targetName == "" {
		return nil, nil
	}
	if nameHash, ok := readCredentialFileName(targetName, email); !ok || nameHash != hash {
		return nil, nil
	}

	records, errList := store.List(ctx)
	if errList != nil {
		if errors.Is(errList, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("list ChatGPT credentials for the account's earlier files: %w", errList)
	}

	var earlier []*coreauth.Auth
	for _, candidate := range records {
		if candidate == nil || !isCodexProvider(candidate.Provider) {
			continue
		}
		name := credentialName(candidate)
		if name == "" || strings.EqualFold(filepath.Base(name), filepath.Base(targetName)) {
			continue
		}
		if !strings.EqualFold(metadataString(candidate.Metadata, "email"), email) {
			continue
		}
		nameHash, ok := readCredentialFileName(name, email)
		if !ok {
			continue
		}
		candidateAccountID := metadataString(candidate.Metadata, "account_id")
		if nameHash != "" && nameHash != hash {
			continue
		}
		if candidateAccountID != "" && candidateAccountID != accountID {
			continue
		}
		if nameHash == "" && candidateAccountID == "" {
			continue
		}
		earlier = append(earlier, candidate)
	}
	return earlier, nil
}

// readCredentialFileName reads a ChatGPT file name as CredentialFileName writes one for email:
// codex-<hash>-<email>[-<plan>].json, whose hash it returns, or codex-<email>[-<plan>].json, of no
// hash. ok is false for any other name. Case is ignored, as Windows IDs are lower-cased.
func readCredentialFileName(name, email string) (hash string, ok bool) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return "", false
	}
	rest, found := strings.CutPrefix(strings.ToLower(filepath.Base(strings.TrimSpace(name))), "codex-")
	if !found {
		return "", false
	}
	if rest, found = strings.CutSuffix(rest, ".json"); !found {
		return "", false
	}
	if len(rest) > 9 && isLowerHex(rest[:8]) && rest[8] == '-' {
		if plan, carries := strings.CutPrefix(rest[9:], email); carries && isPlanSuffix(plan) {
			return rest[:8], true
		}
	}
	if plan, carries := strings.CutPrefix(rest, email); carries && isPlanSuffix(plan) {
		return "", true
	}
	return "", false
}

// isPlanSuffix reports whether s is what CredentialFileName puts after the address: nothing, or a
// hyphen and the plan normalizePlanTypeForFilename writes (letters and digits joined by hyphens).
func isPlanSuffix(s string) bool {
	if s == "" {
		return true
	}
	plan, found := strings.CutPrefix(s, "-")
	if !found {
		return false
	}
	for _, part := range strings.Split(plan, "-") {
		if part == "" {
			return false
		}
		for _, r := range part {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				return false
			}
		}
	}
	return true
}

func isLowerHex(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func isCodexProvider(provider string) bool {
	return strings.EqualFold(strings.TrimSpace(provider), "codex")
}

func credentialName(auth *coreauth.Auth) string {
	if name := strings.TrimSpace(auth.FileName); name != "" {
		return name
	}
	return strings.TrimSpace(auth.ID)
}

func targetEmail(target *coreauth.Auth) string {
	if email := metadataString(target.Metadata, "email"); email != "" {
		return email
	}
	if storage, ok := target.Storage.(*CodexTokenStorage); ok && storage != nil {
		return strings.TrimSpace(storage.Email)
	}
	return ""
}

// targetAccountID is the workspace a sign-in's record is of: its metadata's account_id (the
// management route's), its storage's (the device flow's and the CLI's, whose metadata has none),
// else its ID token's, which both name the file by.
func targetAccountID(target *coreauth.Auth) string {
	if accountID := metadataString(target.Metadata, "account_id"); accountID != "" {
		return accountID
	}
	idToken := metadataString(target.Metadata, "id_token")
	if storage, ok := target.Storage.(*CodexTokenStorage); ok && storage != nil {
		if accountID := strings.TrimSpace(storage.AccountID); accountID != "" {
			return accountID
		}
		if storageToken := strings.TrimSpace(storage.IDToken); storageToken != "" {
			idToken = storageToken
		}
	}
	if idToken == "" {
		return ""
	}
	claims, errParse := ParseJWTToken(idToken)
	if errParse != nil || claims == nil {
		return ""
	}
	return strings.TrimSpace(claims.GetAccountID())
}

func metadataString(metadata map[string]any, key string) string {
	value, _ := metadata[key].(string)
	return strings.TrimSpace(value)
}
