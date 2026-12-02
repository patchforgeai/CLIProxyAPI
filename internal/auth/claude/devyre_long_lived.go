package claude

// devyre: Claude Code's long-lived token, what `claude setup-token` makes (devyre/README.md,
// "Long-lived Claude tokens"). Anvil's Claude accounts sign in with it since 2026-12-01: a
// claude.ai sign-in ends about four weeks after it is made whatever its refreshes do, and a
// long-lived token lasts a year with nothing to refresh.
//
// Read in the bundle of Claude Code 2.1.296 (`@anthropic-ai/claude-agent-sdk` 0.3.296) and
// 2.1.334, as text: its setup-token runs the same browser consent as its login, on claude.ai's
// authorize page with the same client id and redirects, asking for the scope `user:inference`
// alone (its `inferenceOnly`), and its token exchange appends `expires_in: 31536000` (its
// `LZ`, a year) to the same body. The answer carries the token, its life (`expires_in`), its
// scope, and the account's and organization's ids and address (`account.uuid`,
// `account.email_address`, `organization.uuid`, `organization.name`), as a login's does. Claude
// Code then looks the profile up once with the new token and shows the token alone. It keeps no
// refresh token of it and never refreshes such a token; "Long-lived tokens ... are limited to
// inference-only".

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	log "github.com/sirupsen/logrus"
)

const (
	// LongLivedScope is the one scope a long-lived token asks for (Claude Code's `user:inference`).
	LongLivedScope = "user:inference"
	// LongLivedExpiresIn is the life a long-lived token asks for, in seconds: a year, as Claude
	// Code asks it.
	LongLivedExpiresIn int64 = 31536000
	// RevokeURL is Claude's token revocation endpoint (RFC 7009), where Claude Code's sign-out
	// sends its refresh token.
	RevokeURL = "https://platform.claude.com/v1/oauth/token/revoke"

	revokeTimeout = 5 * time.Second
)

// GenerateLongLivedAuthURL is GenerateAuthURL for a long-lived token: its scope alone, and the
// redirect the caller answers on (RedirectURI when empty). The token exchange is
// ExchangeCodeForLongLivedToken's, with the same redirect.
func (o *ClaudeAuth) GenerateLongLivedAuthURL(state string, pkceCodes *PKCECodes, redirectURI string) (string, string, error) {
	if redirectURI == "" {
		redirectURI = RedirectURI
	}
	return o.generateAuthURL(state, pkceCodes, redirectURI, LongLivedScope)
}

// ExchangeCodeForLongLivedToken exchanges a long-lived sign-in's code for its token, asking for
// a year's life. The bundle keeps no refresh token: nothing refreshes such a token.
func (o *ClaudeAuth) ExchangeCodeForLongLivedToken(ctx context.Context, code, state string, pkceCodes *PKCECodes, redirectURI string) (*ClaudeAuthBundle, error) {
	if redirectURI == "" {
		redirectURI = RedirectURI
	}
	return o.exchangeCodeForTokens(ctx, code, state, pkceCodes, redirectURI, true)
}

// devyreLongLivedTokenData makes the token data of an exchange a long-lived token's: the token
// ends when its answer says (the life asked for where it says none, as Claude Code shows it), and
// that is the sign-in's end too; a refresh token the answer gave is kept for revoking alone. The
// router logs what the answer gave, never a token.
func devyreLongLivedTokenData(data *ClaudeTokenData, answer tokenResponse, answeredAt time.Time) {
	life := int64(answer.ExpiresIn)
	if life <= 0 {
		life = LongLivedExpiresIn
	}
	ends := answeredAt.Add(time.Duration(life) * time.Second)
	data.LongLived = true
	data.Expire = ends.Format(time.RFC3339)
	data.RefreshTokenExpiresAt = tokenrefresh.FormatEnd(ends)
	data.RevocationToken = data.RefreshToken
	data.RefreshToken = ""
	data.Scope = strings.TrimSpace(answer.Scope)
	if data.Scope == "" {
		data.Scope = LongLivedScope
	}
	log.WithFields(log.Fields{
		"ends_at":               tokenrefresh.FormatEnd(ends),
		"life_days":             life / 86400,
		"life_answered":         answer.ExpiresIn > 0,
		"scope":                 data.Scope,
		"refresh_token_given":   data.RevocationToken != "",
		"sign_in_end_answered":  answer.RefreshTokenExpiresIn != nil,
		"account_answered":      strings.TrimSpace(answer.Account.UUID) != "",
		"organization_answered": strings.TrimSpace(answer.Organization.UUID) != "",
	}).Info("claude long-lived token made")
}

// devyreLongLivedLookup replays what Claude Code's setup-token does after its exchange: one
// profile lookup with the new token, which an inference-only token may be refused (its own reads
// of the profile and the usage ask for `user:profile` first). Its identity wins where it answers,
// as a login's does; a refusal costs nothing, the identity being the token answer's. Whether it
// answered is logged, which the first real sign-in tells.
func (o *ClaudeAuth) devyreLongLivedLookup(ctx context.Context, accessToken string) *OAuthProfile {
	profile, errProfile := o.FetchOAuthProfile(ctx, accessToken)
	if errProfile != nil {
		log.Infof("claude long-lived token: the profile lookup was not answered: %v", errProfile)
		return nil
	}
	log.Info("claude long-lived token: the profile lookup answered")
	return profile
}

// revokeRequest is a revocation's body, in the key order Claude Code's sign-out sends.
type revokeRequest struct {
	Token         string `json:"token"`
	TokenTypeHint string `json:"token_type_hint"`
	ClientID      string `json:"client_id"`
}

// RevokeLongLivedToken asks Claude to end a long-lived token, as a removal of its account does:
// its grant's refresh token where its answer gave one (what Claude Code's own sign-out sends, which
// RFC 7009 has end the access tokens of that grant too), and the token itself. It reports whether
// an answer said one ended (200, which RFC 7009 gives a token it revoked, and one it holds invalid
// already). Each answer's status is logged, never a token. Claude Code never revokes a long-lived
// token itself: it points the person at claude.ai's settings for Claude Code (2.1.326 and later).
func (o *ClaudeAuth) RevokeLongLivedToken(ctx context.Context, account, accessToken, revocationToken string) bool {
	ended := false
	if revocationToken != "" && o.revoke(ctx, account, revocationToken, "refresh_token") == http.StatusOK {
		ended = true
	}
	if accessToken != "" && o.revoke(ctx, account, accessToken, "access_token") == http.StatusOK {
		ended = true
	}
	return ended
}

// revoke sends one revocation and returns its answer's status, 0 when none came.
func (o *ClaudeAuth) revoke(ctx context.Context, account, token, hint string) int {
	if o == nil || o.httpClient == nil {
		return 0
	}
	body, errMarshal := json.Marshal(revokeRequest{Token: token, TokenTypeHint: hint, ClientID: ClientID})
	if errMarshal != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(ctx, revokeTimeout)
	defer cancel()
	req, errRequest := http.NewRequestWithContext(ctx, http.MethodPost, RevokeURL, strings.NewReader(string(body)))
	if errRequest != nil {
		return 0
	}
	applyClaudeOAuthAxiosHeaders(req)
	resp, errDo := o.httpClient.Do(req)
	if errDo != nil {
		log.WithFields(log.Fields{"auth_index": account, "token_type": hint}).Infof("claude long-lived token: the revocation got no answer: %v", errDo)
		return 0
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("failed to close the revocation's answer: %v", errClose)
		}
	}()
	log.WithFields(log.Fields{"auth_index": account, "token_type": hint, "status": resp.StatusCode}).Info("claude long-lived token: revocation answered")
	return resp.StatusCode
}
