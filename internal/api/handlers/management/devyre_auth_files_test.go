package management

import (
	"testing"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyre: the listing names a Claude credential's account and its organization, as its metadata
// keeps them from the account's profile, so an app tells two organizations of one address apart
// where the credential's file name does not (a legacy name, or one an address change left behind).
func TestDevyreListsAccountAndOrganization(t *testing.T) {
	entry := gin.H{}
	devyreAddAccountIdentity(entry, &coreauth.Auth{Metadata: map[string]any{
		"account_uuid":      " 0b1e5a5e-account ",
		"organization_uuid": "6f0c2d1e-organization",
		"email":             "ada@example.com",
	}})
	if entry["account_uuid"] != "0b1e5a5e-account" || entry["organization_uuid"] != "6f0c2d1e-organization" {
		t.Fatalf("listed %#v", entry)
	}
	if _, ok := entry["email"]; ok {
		t.Fatalf("listed more than the account and organization: %#v", entry)
	}

	// Neither known (a profile not read yet, another provider): neither listed.
	bare := gin.H{}
	devyreAddAccountIdentity(bare, &coreauth.Auth{Metadata: map[string]any{"organization_uuid": "  "}})
	devyreAddAccountIdentity(bare, &coreauth.Auth{})
	devyreAddAccountIdentity(bare, nil)
	if len(bare) != 0 {
		t.Fatalf("listed %#v", bare)
	}
}
