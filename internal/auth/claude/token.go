// Package claude provides authentication and token management functionality
// for Anthropic's Claude AI services. It handles OAuth2 token storage, serialization,
// and retrieval for maintaining authenticated sessions with the Claude API.
package claude

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/authseal"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
)

// ClaudeTokenStorage stores OAuth2 token information for Anthropic Claude API authentication.
// It maintains compatibility with the existing auth system while adding Claude-specific fields
// for managing access tokens, refresh tokens, and user account information.
type ClaudeTokenStorage struct {
	// IDToken is the JWT ID token containing user claims and identity information.
	IDToken string `json:"id_token"`

	// AccessToken is the OAuth2 access token used for authenticating API requests.
	AccessToken string `json:"access_token"`

	// RefreshToken is used to obtain new access tokens when the current one expires.
	RefreshToken string `json:"refresh_token"`

	// LastRefresh is the timestamp of the last token refresh operation.
	LastRefresh string `json:"last_refresh"`

	// Email is the Anthropic account email address associated with this token.
	Email string `json:"email"`

	// AccountUUID identifies the Anthropic account returned by OAuth.
	AccountUUID string `json:"account_uuid,omitempty"`

	// OrganizationUUID identifies the Anthropic organization returned by OAuth.
	OrganizationUUID string `json:"organization_uuid,omitempty"`

	// OrganizationName is the display name returned by OAuth.
	OrganizationName string `json:"organization_name,omitempty"`

	// DeviceIDs contains the single device identity assigned to this credential.
	DeviceIDs []string `json:"claude_device_ids,omitempty"`

	// Type indicates the authentication provider type, always "claude" for this storage.
	Type string `json:"type"`

	// Expire is the timestamp when the current access token expires.
	Expire string `json:"expired"`

	// RefreshTokenExpiresAt is when the sign-in ends (RFC 3339): Claude ends a sign-in at a time
	// it gives at sign-in (refresh_token_expires_in), which refreshing never moves later. Empty
	// while no answer has said.
	RefreshTokenExpiresAt string `json:"refresh_token_expires_at,omitempty"`

	// Scope is what the token was granted, where its answer said (a long-lived token's:
	// user:inference).
	Scope string `json:"scope,omitempty"`

	// SetupToken marks Claude Code's long-lived token (what `claude setup-token` makes; devyre:
	// devyre_long_lived.go): it ends a year after it is made and nothing refreshes it. The key is
	// the one upstream's executor already reads to look no profile up with such a token.
	SetupToken bool `json:"setup_token,omitempty"`

	// RevocationToken is the refresh token a long-lived token's answer gave, if any: never spent,
	// kept only to end the token's grant at Anthropic when its account is removed.
	RevocationToken string `json:"revocation_token,omitempty"`

	// ProfilePlan is what a long-lived token's one profile lookup at sign-in said of the plan,
	// where it answered: the only time such a token may read it (devyre: devyre_long_lived.go).
	ProfilePlan map[string]any `json:"profile_plan,omitempty"`

	// LongLivedRefused is why a sign-in that asked for a long-lived token went on as a four-week
	// one (devyre: devyre_long_lived.go): kept with this sign-in alone, which its listing says.
	LongLivedRefused *LongLivedRefusal `json:"long_lived_refused,omitempty"`

	// SignedInAt is when the sign-in was made (RFC 3339): a long-lived token's name among the
	// computers its supervising app carries it to, kept as the computer that made it has it
	// (devyre: management devyre_carry.go).
	SignedInAt string `json:"signed_in_at,omitempty"`

	// CarriedIn marks a token another computer's sign-in made, carried here (devyre:
	// management devyre_carry.go): one the person never signed in on this computer.
	CarriedIn bool `json:"carried_in,omitempty"`

	// CarriedFor is the cloud account it was carried here under (devyre: coreauth.CarriedFor).
	CarriedFor []string `json:"carried_for,omitempty"`

	// Metadata holds arbitrary key-value pairs injected via hooks.
	// It is not exported to JSON directly to allow flattening during serialization.
	Metadata map[string]any `json:"-"`
}

// SetMetadata allows external callers to inject metadata into the storage before saving.
func (ts *ClaudeTokenStorage) SetMetadata(meta map[string]any) {
	ts.Metadata = meta
}

// SaveTokenToFile serializes the Claude token storage to a JSON file.
// This method creates the necessary directory structure and writes the token
// data in JSON format to the specified file path for persistent storage.
// It merges any injected metadata into the top-level JSON object.
//
// Parameters:
//   - authFilePath: The full path where the token file should be saved
//
// Returns:
//   - error: An error if the operation fails, nil otherwise
func (ts *ClaudeTokenStorage) SaveTokenToFile(authFilePath string) error {
	misc.LogSavingCredentials(authFilePath)
	ts.Type = "claude"

	// Create directory structure if it doesn't exist
	if err := os.MkdirAll(filepath.Dir(authFilePath), 0700); err != nil {
		return fmt.Errorf("failed to create directory: %v", err)
	}

	// Merge metadata using helper
	data, errMerge := misc.MergeMetadata(ts, ts.Metadata)
	if errMerge != nil {
		return fmt.Errorf("failed to merge metadata: %w", errMerge)
	}

	// devyre: sealed with -auth-files-key-stdin and replaced atomically (internal/authseal).
	if errWrite := authseal.WriteJSON(authFilePath, data, ""); errWrite != nil {
		return fmt.Errorf("failed to write token to file: %w", errWrite)
	}
	return nil
}
