package codex

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyreListStore lists what it holds and is never asked to save or delete.
type devyreListStore struct {
	records []*coreauth.Auth
	err     error
}

func (s *devyreListStore) List(context.Context) ([]*coreauth.Auth, error) {
	return s.records, s.err
}

func (*devyreListStore) Save(context.Context, *coreauth.Auth) (string, error) {
	panic("unexpected Save call")
}

func (*devyreListStore) Delete(context.Context, string) error {
	panic("unexpected Delete call")
}

func devyreIDToken(t *testing.T, email, accountID, plan string) string {
	t.Helper()
	claims, err := json.Marshal(map[string]any{
		"email": email,
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": accountID,
			"chatgpt_plan_type":  plan,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	return header + "." + base64.RawURLEncoding.EncodeToString(claims) + "."
}

func devyreCodexRecord(name string, metadata map[string]any) *coreauth.Auth {
	return &coreauth.Auth{ID: name, FileName: name, Provider: "codex", Metadata: metadata}
}

// The hash a sign-in's file name carries is the one the management route and the device flow
// compute from the ID token's account ID, and the one the file's account_id hashes to.
func TestDevyreEarlierFilesNameTheWorkspaceAsASignInDoes(t *testing.T) {
	const accountID = "4f1c2b9e-0d7a-4c5e-9b1f-2a3d4e5f6a7b"
	claims, err := ParseJWTToken(devyreIDToken(t, "xo@icloud.com", accountID, "pro"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(claims.GetAccountID()))
	if got, want := AccountHash(claims.GetAccountID()), hex.EncodeToString(digest[:])[:8]; got != want {
		t.Fatalf("AccountHash = %q, want the route's %q", got, want)
	}
	if AccountHash("  ") != "" {
		t.Fatal("no account ID has a hash")
	}
	name := CredentialFileName("xo@icloud.com", "pro", AccountHash(accountID), true)
	if hash, ok := readCredentialFileName(name, "XO@iCloud.com"); !ok || hash != AccountHash(accountID) {
		t.Fatalf("read %q = %q %v", name, hash, ok)
	}
}

func TestDevyreEarlierFilesOfAChatGPTAccount(t *testing.T) {
	const (
		email     = "Xo@iCloud.com"
		accountID = "acct-personal"
		otherID   = "acct-team"
	)
	hash := AccountHash(accountID)
	targetName := CredentialFileName(email, "prolite", hash, true)
	target := func() *coreauth.Auth {
		return devyreCodexRecord(targetName, map[string]any{"email": email, "account_id": accountID, "plan_type": "prolite"})
	}
	lower := strings.ToLower

	tests := []struct {
		name      string
		candidate *coreauth.Auth
		want      bool
	}{
		{"its file under the earlier plan", devyreCodexRecord(CredentialFileName(email, "pro", hash, true), map[string]any{"email": email, "account_id": accountID}), true},
		{"its file under the earlier plan, lower-cased as Windows lists it", devyreCodexRecord(lower(CredentialFileName(email, "pro", hash, true)), map[string]any{"email": lower(email), "account_id": accountID}), true},
		{"its file under the earlier plan, without an account_id", devyreCodexRecord(CredentialFileName(email, "pro", hash, true), map[string]any{"email": " " + email + " "}), true},
		{"its file under a name of no plan", devyreCodexRecord(CredentialFileName(email, "", hash, true), map[string]any{"email": email, "account_id": accountID}), true},
		{"a legacy name of the address and plan, the workspace's account_id", devyreCodexRecord(CredentialFileName(email, "pro", "", true), map[string]any{"email": email, "account_id": accountID}), true},
		{"a legacy name of the address alone, the workspace's account_id", devyreCodexRecord(CredentialFileName(email, "", "", true), map[string]any{"email": email, "account_id": accountID}), true},
		{"a legacy name without an account_id", devyreCodexRecord(CredentialFileName(email, "pro", "", true), map[string]any{"email": email}), false},
		{"the address in another workspace", devyreCodexRecord(CredentialFileName(email, "team", AccountHash(otherID), true), map[string]any{"email": email, "account_id": otherID}), false},
		{"the address in another workspace, by its hash alone", devyreCodexRecord(CredentialFileName(email, "pro", AccountHash(otherID), true), map[string]any{"email": email}), false},
		{"the address in another workspace under a legacy name", devyreCodexRecord(CredentialFileName(email, "team", "", true), map[string]any{"email": email, "account_id": otherID}), false},
		{"the workspace's hash, another account_id", devyreCodexRecord(CredentialFileName(email, "pro", hash, true), map[string]any{"email": email, "account_id": otherID}), false},
		{"the workspace under another address", devyreCodexRecord(CredentialFileName("yo@icloud.com", "pro", hash, true), map[string]any{"email": "yo@icloud.com", "account_id": accountID}), false},
		{"the address in the name, another in the file", devyreCodexRecord(CredentialFileName(email, "pro", hash, true), map[string]any{"email": "yo@icloud.com", "account_id": accountID}), false},
		{"no address in the file", devyreCodexRecord(CredentialFileName(email, "pro", hash, true), map[string]any{"account_id": accountID}), false},
		{"a longer address in the name", devyreCodexRecord("codex-"+hash+"-"+email+".au-pro.json", map[string]any{"email": email, "account_id": accountID}), false},
		{"a name of its own", devyreCodexRecord("my-chatgpt.json", map[string]any{"email": email, "account_id": accountID}), false},
		{"the record's own file", devyreCodexRecord(targetName, map[string]any{"email": email, "account_id": accountID}), false},
		{"the record's own file, lower-cased as Windows lists it", devyreCodexRecord(lower(targetName), map[string]any{"email": email, "account_id": accountID}), false},
		{"another provider's file of the address", &coreauth.Auth{ID: "claude-" + email + ".json", FileName: "claude-" + email + ".json", Provider: "claude", Metadata: map[string]any{"email": email, "account_id": accountID}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := FindEarlierCredentials(context.Background(), &devyreListStore{records: []*coreauth.Auth{tt.candidate}}, target())
			if err != nil {
				t.Fatal(err)
			}
			if (len(got) == 1) != tt.want || len(got) > 1 {
				t.Fatalf("found %d, want the candidate %v", len(got), tt.want)
			}
		})
	}

	t.Run("every earlier file at once", func(t *testing.T) {
		pro := devyreCodexRecord(CredentialFileName(email, "pro", hash, true), map[string]any{"email": email, "account_id": accountID})
		legacy := devyreCodexRecord(CredentialFileName(email, "plus", "", true), map[string]any{"email": email, "account_id": accountID})
		team := devyreCodexRecord(CredentialFileName(email, "team", AccountHash(otherID), true), map[string]any{"email": email, "account_id": otherID})
		own := devyreCodexRecord(targetName, map[string]any{"email": email, "account_id": accountID})
		got, err := FindEarlierCredentials(context.Background(), &devyreListStore{records: []*coreauth.Auth{pro, team, own, legacy}}, target())
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || got[0] != pro || got[1] != legacy {
			t.Fatalf("found %v, want the pro and the legacy file", got)
		}
	})
}

// A record finds the account's earlier files only when it is named as a sign-in names it, for
// the workspace its account ID is, wherever the record keeps that ID.
func TestDevyreEarlierFilesOfTheRecordASignInMakes(t *testing.T) {
	const (
		email     = "xo@icloud.com"
		accountID = "acct-personal"
	)
	hash := AccountHash(accountID)
	earlier := devyreCodexRecord(CredentialFileName(email, "pro", hash, true), map[string]any{"email": email, "account_id": accountID})
	named := CredentialFileName(email, "prolite", hash, true)

	tests := []struct {
		name   string
		target *coreauth.Auth
		want   bool
	}{
		{"the management route's: account_id in its metadata", devyreCodexRecord(named, map[string]any{"email": email, "account_id": accountID}), true},
		{"the device flow's and the CLI's: account_id in its storage alone", &coreauth.Auth{ID: named, FileName: named, Provider: "codex",
			Storage: &CodexTokenStorage{Email: email, AccountID: accountID}, Metadata: map[string]any{"email": email, "plan_type": "prolite"}}, true},
		{"the account ID in its ID token alone", &coreauth.Auth{ID: named, FileName: named, Provider: "codex",
			Storage: &CodexTokenStorage{Email: email, IDToken: devyreIDToken(t, email, accountID, "prolite")}, Metadata: map[string]any{"email": email}}, true},
		{"its address in its storage alone", &coreauth.Auth{ID: named, FileName: named, Provider: "codex",
			Storage: &CodexTokenStorage{Email: email, AccountID: accountID}, Metadata: map[string]any{}}, true},
		{"named for the address alone", devyreCodexRecord(CredentialFileName(email, "prolite", "", true), map[string]any{"email": email, "account_id": accountID}), false},
		{"named for another workspace", devyreCodexRecord(CredentialFileName(email, "prolite", AccountHash("acct-team"), true), map[string]any{"email": email, "account_id": accountID}), false},
		{"named for another address", devyreCodexRecord(CredentialFileName("yo@icloud.com", "prolite", hash, true), map[string]any{"email": email, "account_id": accountID}), false},
		{"of no workspace", devyreCodexRecord(named, map[string]any{"email": email}), false},
		{"of no address", devyreCodexRecord(named, map[string]any{"account_id": accountID}), false},
		{"another provider's", &coreauth.Auth{ID: named, FileName: named, Provider: "claude", Metadata: map[string]any{"email": email, "account_id": accountID}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := FindEarlierCredentials(context.Background(), &devyreListStore{records: []*coreauth.Auth{earlier}}, tt.target)
			if err != nil {
				t.Fatal(err)
			}
			if (len(got) == 1) != tt.want {
				t.Fatalf("found %d, want the earlier file %v", len(got), tt.want)
			}
		})
	}

	target := devyreCodexRecord(named, map[string]any{"email": email, "account_id": accountID})
	if got, err := FindEarlierCredentials(context.Background(), &devyreListStore{err: fmt.Errorf("walk: %w", os.ErrNotExist)}, target); err != nil || got != nil {
		t.Fatalf("an auth folder not made yet: %v %v, want nothing", got, err)
	}
	failed := errors.New("access denied")
	if _, err := FindEarlierCredentials(context.Background(), &devyreListStore{err: failed}, target); !errors.Is(err, failed) {
		t.Fatalf("a listing that failed: %v, want its error", err)
	}
}
