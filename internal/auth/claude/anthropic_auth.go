// Package claude provides OAuth2 authentication functionality for Anthropic's Claude API.
// This package implements the complete OAuth2 flow with PKCE (Proof Key for Code Exchange)
// for secure authentication with Claude API, including token exchange, refresh, and storage.
package claude

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	log "github.com/sirupsen/logrus"
)

// OAuth configuration constants for Claude/Anthropic
const (
	AuthURL = "https://claude.ai/oauth/authorize"
	// TokenURL is the authorization-code exchange endpoint. Claude Code 2.1.220
	// posts the code exchange to platform.claude.com, not api.anthropic.com.
	TokenURL        = "https://platform.claude.com/v1/oauth/token"
	RefreshTokenURL = "https://platform.claude.com/v1/oauth/token"
	ProfileURL      = "https://api.anthropic.com/api/oauth/profile"
	// RolesURL is the claude_cli role endpoint the native client queries right
	// after a successful token exchange, alongside the profile lookup.
	RolesURL         = "https://api.anthropic.com/api/oauth/claude_cli/roles"
	ClientID         = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
	RedirectURI      = "http://localhost:54545/callback"
	ClaudeOAuthScope = "user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload"

	claudeRefreshHandshakeTimeout = 10 * time.Second
)

// tokenResponse represents the response structure from Anthropic's OAuth token endpoint.
// It contains access token, refresh token, and associated user/organization information.
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	// Scope is what the token was granted: Claude Code keeps it beside the token.
	Scope string `json:"scope"`
	// RefreshTokenExpiresIn is how long the sign-in lasts from this answer, when it says.
	RefreshTokenExpiresIn *int64 `json:"refresh_token_expires_in"`
	Organization          struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
	} `json:"organization"`
	Account struct {
		UUID         string `json:"uuid"`
		EmailAddress string `json:"email_address"`
	} `json:"account"`
}

// authorizationCodeExchangeRequest is the authorization-code exchange body.
// Field order is significant: it mirrors the key order observed in native
// Claude Code 2.1.220 traffic to platform.claude.com/v1/oauth/token.
type authorizationCodeExchangeRequest struct {
	GrantType    string `json:"grant_type"`
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	ClientID     string `json:"client_id"`
	CodeVerifier string `json:"code_verifier"`
	State        string `json:"state"`
	// ExpiresIn asks for a long-lived token's life (devyre_long_lived.go), last as Claude Code
	// 2.1.296 appends it to the same body for `claude setup-token`.
	ExpiresIn int64 `json:"expires_in,omitempty"`
}

// OAuthProfile is the account identity returned by Anthropic's OAuth profile endpoint.
type OAuthProfile struct {
	Account struct {
		UUID  string `json:"uuid"`
		Email string `json:"email"`
	} `json:"account"`
	Organization struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
	} `json:"organization"`
}

// ClaudeAuth handles Anthropic OAuth2 authentication flow.
// It provides methods for generating authorization URLs, exchanging codes for tokens,
// and refreshing expired tokens using PKCE for enhanced security.
type ClaudeAuth struct {
	httpClient *http.Client
	// devyre: what the count the check and a revocation's proof ask takes (devyre_long_lived.go
	// TokenCount): the configuration and the proxy the router sends Claude Code's own counts with.
	cfg      *config.Config
	proxyURL string
	// countFor is the credential the count's models are the account list of (CountingFor).
	countFor string
}

// NewClaudeAuth creates a new Anthropic authentication service.
// It initializes the HTTP client with a custom TLS transport that uses Firefox
// fingerprint to bypass Cloudflare's TLS fingerprinting on Anthropic domains.
//
// Parameters:
//   - cfg: The application configuration containing proxy settings
//
// Returns:
//   - *ClaudeAuth: A new Claude authentication service instance
func NewClaudeAuth(cfg *config.Config) *ClaudeAuth {
	return NewClaudeAuthWithProxyURL(cfg, "")
}

// NewClaudeAuthWithProxyURL creates a new Anthropic authentication service with a proxy override.
// proxyURL takes precedence over cfg.ProxyURL when non-empty.
func NewClaudeAuthWithProxyURL(cfg *config.Config, proxyURL string) *ClaudeAuth {
	effectiveProxyURL := strings.TrimSpace(proxyURL)
	var sdkCfg *config.SDKConfig
	if cfg != nil {
		sdkCfgCopy := cfg.SDKConfig
		if effectiveProxyURL == "" {
			effectiveProxyURL = strings.TrimSpace(cfg.ProxyURL)
		}
		sdkCfgCopy.ProxyURL = effectiveProxyURL
		sdkCfg = &sdkCfgCopy
	} else if effectiveProxyURL != "" {
		sdkCfgCopy := config.SDKConfig{ProxyURL: effectiveProxyURL}
		sdkCfg = &sdkCfgCopy
	}

	// Use custom HTTP client with Firefox TLS fingerprint to bypass
	// Cloudflare's bot detection on Anthropic domains.
	return &ClaudeAuth{
		httpClient: NewAnthropicHttpClient(sdkCfg),
		cfg:        cfg,
		proxyURL:   strings.TrimSpace(proxyURL),
	}
}

func applyClaudeOAuthAxiosHeaders(req *http.Request) {
	if req == nil {
		return
	}
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "axios/1.15.2")
	req.Header.Set("Accept-Encoding", "gzip, compress, deflate, br")
	req.Header.Set("Connection", "close")
	req.Close = true
}

// fetchOAuthControlPlaneJSON issues an Axios-shaped OAuth control-plane GET and
// returns the decoded response body. label names the endpoint in error text.
func (o *ClaudeAuth) fetchOAuthControlPlaneJSON(ctx context.Context, endpoint, accessToken, label string) ([]byte, error) {
	if o == nil || o.httpClient == nil {
		return nil, fmt.Errorf("fetch Claude OAuth %s: HTTP client is nil", label)
	}
	accessToken = strings.TrimSpace(accessToken)
	if accessToken == "" {
		return nil, fmt.Errorf("fetch Claude OAuth %s: access token is empty", label)
	}
	req, errRequest := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if errRequest != nil {
		return nil, fmt.Errorf("create Claude OAuth %s request: %w", label, errRequest)
	}
	applyClaudeOAuthAxiosHeaders(req)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Cache-Control", "no-cache")

	resp, errDo := o.httpClient.Do(req)
	if errDo != nil {
		return nil, fmt.Errorf("fetch Claude OAuth %s: %w", label, errDo)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("failed to close Claude OAuth %s response body: %v", label, errClose)
		}
	}()
	body, errRead := readClaudeOAuthResponseBody(resp)
	if errRead != nil {
		return nil, fmt.Errorf("read Claude OAuth %s response: %w", label, errRead)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("fetch Claude OAuth %s failed with status %d", label, resp.StatusCode)
	}
	return body, nil
}

// FetchOAuthProfile retrieves the account identity associated with an OAuth access token.
func (o *ClaudeAuth) FetchOAuthProfile(ctx context.Context, accessToken string) (*OAuthProfile, error) {
	body, errFetch := o.fetchOAuthControlPlaneJSON(ctx, ProfileURL, accessToken, "profile")
	if errFetch != nil {
		return nil, errFetch
	}
	var profile OAuthProfile
	if errUnmarshal := json.Unmarshal(body, &profile); errUnmarshal != nil {
		return nil, fmt.Errorf("parse Claude OAuth profile response: %w", errUnmarshal)
	}
	if strings.TrimSpace(profile.Account.UUID) == "" {
		return nil, fmt.Errorf("fetch Claude OAuth profile: response account UUID is empty")
	}
	return &profile, nil
}

// FetchOAuthRoles performs the claude_cli roles lookup the native client issues
// alongside the profile query after a token exchange. Only the request shape is
// covered by captured evidence, so the payload stays opaque and is returned raw
// instead of being decoded into a guessed structure.
func (o *ClaudeAuth) FetchOAuthRoles(ctx context.Context, accessToken string) (json.RawMessage, error) {
	body, errFetch := o.fetchOAuthControlPlaneJSON(ctx, RolesURL, accessToken, "claude_cli roles")
	if errFetch != nil {
		return nil, errFetch
	}
	if !json.Valid(body) {
		return nil, fmt.Errorf("parse Claude OAuth claude_cli roles response: body is not valid JSON")
	}
	return json.RawMessage(body), nil
}

// inspectOAuthAccount replays the login companion control-plane calls the native
// client makes within roughly 500ms of a successful token exchange: the account
// profile lookup followed by the claude_cli roles lookup. Both are advisory, so
// failures are logged and never fail the surrounding login.
func (o *ClaudeAuth) inspectOAuthAccount(ctx context.Context, accessToken string) *OAuthProfile {
	profile, errProfile := o.FetchOAuthProfile(ctx, accessToken)
	if errProfile != nil {
		log.Warnf("fetch Claude OAuth profile after token exchange: %v", errProfile)
		profile = nil
	}
	if _, errRoles := o.FetchOAuthRoles(ctx, accessToken); errRoles != nil {
		log.Warnf("fetch Claude OAuth claude_cli roles after token exchange: %v", errRoles)
	}
	return profile
}

// GenerateAuthURL creates the OAuth authorization URL with PKCE.
// This method generates a secure authorization URL including PKCE challenge codes
// for the OAuth2 flow with Anthropic's API.
//
// Parameters:
//   - state: A random state parameter for CSRF protection
//   - pkceCodes: The PKCE codes for secure code exchange
//
// Returns:
//   - string: The complete authorization URL
//   - string: The state parameter for verification
//   - error: An error if PKCE codes are missing or URL generation fails
func (o *ClaudeAuth) GenerateAuthURL(state string, pkceCodes *PKCECodes) (string, string, error) {
	// devyre: GenerateAuthURLWithRedirect (devyre_redirect.go) passes another loopback redirect,
	// and GenerateLongLivedAuthURL (devyre_long_lived.go) a long-lived token's scope.
	return o.generateAuthURL(state, pkceCodes, RedirectURI, ClaudeOAuthScope)
}

func (o *ClaudeAuth) generateAuthURL(state string, pkceCodes *PKCECodes, redirectURI, scope string) (string, string, error) {
	if pkceCodes == nil {
		return "", "", fmt.Errorf("PKCE codes are required")
	}

	params := url.Values{
		"code":                  {"true"},
		"client_id":             {ClientID},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI},
		"scope":                 {scope},
		"code_challenge":        {pkceCodes.CodeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
	}

	authURL := fmt.Sprintf("%s?%s", AuthURL, params.Encode())
	return authURL, state, nil
}

// parseCodeAndState extracts the authorization code and state from the callback response.
// It handles the parsing of the code parameter which may contain additional fragments.
//
// Parameters:
//   - code: The raw code parameter from the OAuth callback
//
// Returns:
//   - parsedCode: The extracted authorization code
//   - parsedState: The extracted state parameter if present
func (c *ClaudeAuth) parseCodeAndState(code string) (parsedCode, parsedState string) {
	splits := strings.Split(code, "#")
	parsedCode = splits[0]
	if len(splits) > 1 {
		parsedState = splits[1]
	}
	return
}

// ExchangeCodeForTokens exchanges authorization code for access tokens.
// This method implements the OAuth2 token exchange flow using PKCE for security.
// It sends the authorization code along with PKCE verifier to get access and refresh tokens.
//
// Parameters:
//   - ctx: The context for the request
//   - code: The authorization code received from OAuth callback
//   - state: The state parameter for verification
//   - pkceCodes: The PKCE codes for secure verification
//
// Returns:
//   - *ClaudeAuthBundle: The complete authentication bundle with tokens
//   - error: An error if token exchange fails
func (o *ClaudeAuth) ExchangeCodeForTokens(ctx context.Context, code, state string, pkceCodes *PKCECodes) (*ClaudeAuthBundle, error) {
	// devyre: ExchangeCodeForTokensWithRedirect (devyre_redirect.go) passes the sign-in's redirect,
	// and ExchangeCodeForLongLivedToken (devyre_long_lived.go) asks for a long-lived token.
	return o.exchangeCodeForTokens(ctx, code, state, pkceCodes, RedirectURI, false)
}

func (o *ClaudeAuth) exchangeCodeForTokens(ctx context.Context, code, state string, pkceCodes *PKCECodes, redirectURI string, longLived bool) (*ClaudeAuthBundle, error) {
	if pkceCodes == nil {
		return nil, fmt.Errorf("PKCE codes are required for token exchange")
	}
	newCode, newState := o.parseCodeAndState(code)

	// Prepare token exchange request. The struct field order reproduces the key
	// order Claude Code 2.1.220 emits on the wire; a map would be re-sorted
	// alphabetically by encoding/json and change the serialized body bytes.
	reqBody := authorizationCodeExchangeRequest{
		GrantType:    "authorization_code",
		Code:         newCode,
		RedirectURI:  redirectURI,
		ClientID:     ClientID,
		CodeVerifier: pkceCodes.CodeVerifier,
		State:        state,
	}
	if longLived {
		reqBody.ExpiresIn = LongLivedExpiresIn
	}

	// A state fragment appended to the callback code takes precedence.
	if newState != "" {
		reqBody.State = newState
	}

	tokenResp, refusal, err := o.postCodeExchange(ctx, reqBody)
	// devyre: a long-lived exchange Claude refuses goes on as a four-week sign-in, with the same
	// code; a passing answer, a refused code and a 200 without a token never do
	// (devyre_long_lived.go answerKindOf).
	var fellBack *LongLivedRefusal
	if longLived && refusal != nil && refusal.kind == answerRefused {
		tokenResp, fellBack, err = o.devyreFourWeeksAfterRefusal(ctx, reqBody, *refusal)
	} else if err != nil {
		err = exchangeError(refusal, err)
	}
	if err != nil {
		return nil, err
	}

	deviceIDs, errDeviceIDs := GenerateDeviceIDPool()
	if errDeviceIDs != nil {
		return nil, errDeviceIDs
	}

	// Create token data.
	answeredAt := time.Now()
	tokenData := ClaudeTokenData{
		AccessToken:      tokenResp.AccessToken,
		RefreshToken:     tokenResp.RefreshToken,
		Email:            tokenResp.Account.EmailAddress,
		AccountUUID:      tokenResp.Account.UUID,
		OrganizationUUID: tokenResp.Organization.UUID,
		OrganizationName: tokenResp.Organization.Name,
		Expire:           answeredAt.Add(time.Duration(tokenResp.ExpiresIn) * time.Second).Format(time.RFC3339),
		// devyre: when this sign-in was made, its long-lived token's name among the computers
		// it is carried to (management devyre_carry.go).
		SignedInAt: SignedInAtText(answeredAt),
	}
	// devyre: a new sign-in's end is the one its answer gives, never one kept from before.
	if ends, ok := tokenrefresh.SignInEnd(answeredAt, tokenResp.RefreshTokenExpiresIn); ok {
		tokenData.RefreshTokenExpiresAt = tokenrefresh.FormatEnd(ends)
	}

	// Replay the native login companion lookups and let the profile response win
	// where it carries identity the token response omitted. devyre: a long-lived token keeps no
	// refresh token and ends when it does, and replays `claude setup-token`'s lookup alone
	// (devyre_long_lived.go).
	var profile *OAuthProfile
	if longLived {
		refused := devyreLongLivedTokenData(&tokenData, tokenResp, answeredAt)
		if fellBack != nil {
			refused = fellBack
		}
		tokenData.LongLivedRefused = refused
		profile, tokenData.ProfilePlan = o.devyreLongLivedLookup(ctx, tokenData, tokenResp)
	} else {
		profile = o.inspectOAuthAccount(ctx, tokenResp.AccessToken)
	}
	if profile != nil {
		if value := strings.TrimSpace(profile.Account.UUID); value != "" {
			tokenData.AccountUUID = value
		}
		if value := strings.TrimSpace(profile.Account.Email); value != "" {
			tokenData.Email = value
		}
		if value := strings.TrimSpace(profile.Organization.UUID); value != "" {
			tokenData.OrganizationUUID = value
		}
		if value := strings.TrimSpace(profile.Organization.Name); value != "" {
			tokenData.OrganizationName = value
		}
	}

	// devyre: a long-lived sign-in that named no account saves nothing (devyre_long_lived.go).
	if longLived {
		if errIdentity := o.devyreRequireIdentity(ctx, tokenData); errIdentity != nil {
			return nil, errIdentity
		}
	}

	// Create auth bundle.
	bundle := &ClaudeAuthBundle{
		TokenData:   tokenData,
		DeviceIDs:   deviceIDs,
		LastRefresh: time.Now().Format(time.RFC3339),
	}

	return bundle, nil
}

// postCodeExchange posts a code exchange's body to the token endpoint and reads its answer: the
// token answer, or an error, with refusal set where an answer came that is not a token (its status
// and words), and nil where none came at all.
func (o *ClaudeAuth) postCodeExchange(ctx context.Context, reqBody authorizationCodeExchangeRequest) (tokenResponse, *LongLivedRefusal, error) {
	var tokenResp tokenResponse
	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return tokenResp, nil, fmt.Errorf("failed to marshal request body: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", TokenURL, strings.NewReader(string(jsonBody)))
	if err != nil {
		return tokenResp, nil, fmt.Errorf("failed to create token request: %w", err)
	}
	applyClaudeOAuthAxiosHeaders(req)

	// devyre: the first exchange since this start logs its answer whole (devyre_long_lived.go
	// devyreLogFirstAnswer), whether it asked for a long-lived token's year.
	asked := log.Fields{"long_lived": reqBody.ExpiresIn > 0}
	resp, err := o.httpClient.Do(req)
	if err != nil {
		devyreLogFirstAnswer("exchange", 0, err.Error(), asked)
		return tokenResp, nil, fmt.Errorf("token exchange request failed: %w", err)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("failed to close response body: %v", errClose)
		}
	}()

	body, err := readClaudeOAuthResponseBody(resp)
	if err != nil {
		devyreLogFirstAnswer("exchange", resp.StatusCode, "an answer that could not be read", asked)
		return tokenResp, nil, fmt.Errorf("failed to read token response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		refusal := &LongLivedRefusal{
			Status: resp.StatusCode,
			Answer: tokenrefresh.AnswerWords(resp.StatusCode, body),
			kind:   answerKindOf(resp.StatusCode, body),
		}
		devyreLogFirstAnswer("exchange", resp.StatusCode, refusal.Answer, asked)
		return tokenResp, refusal, fmt.Errorf("token exchange failed with status %d: %s", resp.StatusCode, string(body))
	}

	// devyre: a 200's token, read under another key where it is not at the top (devyre_long_lived.go
	// tokenAnswerOf); one that holds none may have spent the code, so it is never posted again.
	// Its words are never logged, as it may hold one.
	if parsed, ok := tokenAnswerOf(body); ok {
		devyreLogFirstAnswer("exchange", resp.StatusCode, "", asked)
		return parsed, nil, nil
	}
	devyreLogFirstAnswer("exchange", resp.StatusCode, "an answer without a token", asked)
	return tokenResp, &LongLivedRefusal{Status: resp.StatusCode, Answer: "an answer without a token", kind: answerNoToken}, fmt.Errorf("token exchange answered without a token")
}

// RefreshTokens spends the refresh token at Claude's token endpoint, by the one refresh policy
// (internal/auth/tokenrefresh), and returns the new tokens with the end of the sign-in when the
// answer gives it. It does not look the account's profile up: the caller saves the rotated
// tokens first (FetchOAuthProfile after), so a lookup that fails or hangs never holds them off
// disk. account names the credential in logs: its index, which holds no address.
func (o *ClaudeAuth) RefreshTokens(ctx context.Context, account, refreshToken string) (*ClaudeTokenData, error) {
	// devyre: RefreshTokensWithScope (devyre_long_lived.go) asks for the scope a token was granted.
	return o.refreshTokens(ctx, account, refreshToken, ClaudeOAuthScope)
}

func (o *ClaudeAuth) refreshTokens(ctx context.Context, account, refreshToken, scope string) (*ClaudeTokenData, error) {
	if refreshToken == "" {
		return nil, fmt.Errorf("refresh token is required")
	}
	if o == nil || o.httpClient == nil {
		return nil, fmt.Errorf("token refresh: HTTP client is nil")
	}
	answer, err := tokenrefresh.Refresh(ctx, tokenrefresh.Exchange{
		Provider:     "claude",
		Account:      account,
		RefreshToken: refreshToken,
		Send: func(ctx context.Context) (*http.Response, error) {
			body, errMarshal := json.Marshal(map[string]any{
				"client_id":     ClientID,
				"grant_type":    "refresh_token",
				"refresh_token": refreshToken,
				"scope":         scope,
			})
			if errMarshal != nil {
				return nil, fmt.Errorf("failed to marshal request body: %w", errMarshal)
			}
			ctx = context.WithValue(ctx, claudeRefreshHandshakeTimeoutContextKey{}, claudeRefreshHandshakeTimeout)
			req, errRequest := http.NewRequestWithContext(ctx, http.MethodPost, RefreshTokenURL, strings.NewReader(string(body)))
			if errRequest != nil {
				return nil, fmt.Errorf("failed to create refresh request: %w", errRequest)
			}
			applyClaudeOAuthAxiosHeaders(req)
			return o.httpClient.Do(req)
		},
		Read: readClaudeOAuthResponseBody,
	})
	if err != nil {
		return nil, err
	}
	tokenData := &ClaudeTokenData{
		AccessToken:  answer.AccessToken,
		RefreshToken: answer.RefreshToken,
		Expire:       answer.ExpiresAt().Format(time.RFC3339),
	}
	if ends, ok := answer.SignInEndsAt(); ok {
		tokenData.RefreshTokenExpiresAt = tokenrefresh.FormatEnd(ends)
	}
	return tokenData, nil
}

// CreateTokenStorage creates a new ClaudeTokenStorage from auth bundle and user info.
// This method converts the authentication bundle into a token storage structure
// suitable for persistence and later use.
//
// Parameters:
//   - bundle: The authentication bundle containing token data
//
// Returns:
//   - *ClaudeTokenStorage: A new token storage instance
func (o *ClaudeAuth) CreateTokenStorage(bundle *ClaudeAuthBundle) *ClaudeTokenStorage {
	storage := &ClaudeTokenStorage{
		AccessToken:      bundle.TokenData.AccessToken,
		RefreshToken:     bundle.TokenData.RefreshToken,
		LastRefresh:      bundle.LastRefresh,
		Email:            bundle.TokenData.Email,
		AccountUUID:      bundle.TokenData.AccountUUID,
		OrganizationUUID: bundle.TokenData.OrganizationUUID,
		OrganizationName: bundle.TokenData.OrganizationName,
		DeviceIDs:        append([]string(nil), bundle.DeviceIDs...),
		Expire:           bundle.TokenData.Expire,

		RefreshTokenExpiresAt: bundle.TokenData.RefreshTokenExpiresAt,

		Scope:           bundle.TokenData.Scope,
		SetupToken:      bundle.TokenData.LongLived,
		RevocationToken: bundle.TokenData.RevocationToken,
		ProfilePlan:     bundle.TokenData.ProfilePlan,

		LongLivedRefused: bundle.TokenData.LongLivedRefused,
		SignedInAt:       bundle.TokenData.SignedInAt,
	}

	return storage
}

// UpdateTokenStorage updates an existing token storage with new token data.
// This method refreshes the token storage with newly obtained access and refresh tokens,
// updating timestamps and expiration information.
//
// Parameters:
//   - storage: The existing token storage to update
//   - tokenData: The new token data to apply
func (o *ClaudeAuth) UpdateTokenStorage(storage *ClaudeTokenStorage, tokenData *ClaudeTokenData) {
	storage.AccessToken = tokenData.AccessToken
	storage.RefreshToken = tokenData.RefreshToken
	storage.LastRefresh = time.Now().Format(time.RFC3339)
	if tokenData.Email != "" {
		storage.Email = tokenData.Email
	}
	if tokenData.AccountUUID != "" {
		storage.AccountUUID = tokenData.AccountUUID
	}
	if tokenData.OrganizationUUID != "" {
		storage.OrganizationUUID = tokenData.OrganizationUUID
	}
	if tokenData.OrganizationName != "" {
		storage.OrganizationName = tokenData.OrganizationName
	}
	storage.Expire = tokenData.Expire
	storage.RefreshTokenExpiresAt = tokenrefresh.EndAfterRefresh(storage.RefreshTokenExpiresAt, tokenData.RefreshTokenExpiresAt)
}
