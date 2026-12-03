package claude

// PKCECodes holds PKCE verification codes for OAuth2 PKCE flow
type PKCECodes struct {
	// CodeVerifier is the cryptographically random string used to correlate
	// the authorization request to the token request
	CodeVerifier string `json:"code_verifier"`
	// CodeChallenge is the SHA256 hash of the code verifier, base64url-encoded
	CodeChallenge string `json:"code_challenge"`
}

// ClaudeTokenData holds OAuth token information from Anthropic
type ClaudeTokenData struct {
	// AccessToken is the OAuth2 access token for API access.
	AccessToken string `json:"access_token"`
	// RefreshToken is used to obtain new access tokens.
	RefreshToken string `json:"refresh_token"`
	// Email is the Anthropic account email.
	Email string `json:"email"`
	// AccountUUID identifies the Anthropic account returned by OAuth.
	AccountUUID string `json:"account_uuid"`
	// OrganizationUUID identifies the Anthropic organization returned by OAuth.
	OrganizationUUID string `json:"organization_uuid"`
	// OrganizationName is the display name returned by OAuth.
	OrganizationName string `json:"organization_name"`
	// Expire is the timestamp of the token expiry.
	Expire string `json:"expired"`
	// RefreshTokenExpiresAt is when the sign-in ends (RFC 3339), from the token answer's
	// refresh_token_expires_in; empty when no answer said.
	RefreshTokenExpiresAt string `json:"refresh_token_expires_at,omitempty"`
	// Scope is what the token was granted, where its answer said (a long-lived token's).
	Scope string `json:"scope,omitempty"`
	// LongLived marks a long-lived token (devyre_long_lived.go): nothing refreshes it.
	LongLived bool `json:"setup_token,omitempty"`
	// RevocationToken is the refresh token a long-lived token's answer gave, if any: never spent,
	// kept to end the token's grant when its account is removed.
	RevocationToken string `json:"revocation_token,omitempty"`
	// ProfilePlan is what a long-lived token's one profile lookup said of the plan, where it
	// answered (devyre_long_lived.go profilePlanOf).
	ProfilePlan map[string]any `json:"profile_plan,omitempty"`
	// LongLivedRefused is why a long-lived sign-in went on as a four-week one: Claude refused the
	// long-lived token, or gave a short life (devyre_long_lived.go); nil otherwise.
	LongLivedRefused *LongLivedRefusal `json:"long_lived_refused,omitempty"`
	// SignedInAt is when the sign-in was made (RFC 3339, to the millisecond): a long-lived token's
	// name among the computers it is carried to (management devyre_carry.go).
	SignedInAt string `json:"signed_in_at,omitempty"`
}

// ClaudeAuthBundle aggregates authentication data after OAuth flow completion
type ClaudeAuthBundle struct {
	// APIKey is the Anthropic API key obtained from token exchange.
	APIKey string `json:"api_key"`
	// TokenData contains the OAuth tokens from the authentication flow.
	TokenData ClaudeTokenData `json:"token_data"`
	// DeviceIDs contains the single device identity persisted with this credential.
	DeviceIDs []string `json:"claude_device_ids"`
	// LastRefresh is the timestamp of the last token refresh.
	LastRefresh string `json:"last_refresh"`
}
