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
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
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

	// CountTokensURL is what proves a revoked token ended: the cheapest inference request, which a
	// token of `user:inference` must be taken for (Claude Code's own `countTokens` asks it so, with
	// OAuth, where it never asks the models list), and which Claude refuses (401) for a token it no
	// longer takes. It counts a message's tokens and spends none of the plan's usage.
	CountTokensURL = "https://api.anthropic.com/v1/messages/count_tokens?beta=true"
	// countTokensModel is the model the count is asked on: one every plan serves.
	countTokensModel = "claude-haiku-4-5"

	revokeTimeout = 5 * time.Second

	// longLivedAtLeast is the shortest life a long-lived token's answer may give and still be kept
	// as one: an answer with a shorter life and a refresh token is an ordinary sign-in, renewed by
	// its refresh token as any other (Anthropic ignored or capped the life asked for).
	longLivedAtLeast = 30 * 24 * time.Hour
)

// ErrNoIdentity is a long-lived sign-in whose answer, and the profile lookup after it, named no
// account: nothing is saved (a credential with no identity would be filed as `claude-.json`, and
// the next such sign-in would take it for itself).
var ErrNoIdentity = errors.New("the sign-in named no account")

// ErrLongLivedRefused is a long-lived sign-in Claude refused whose code the four-week exchange
// after it could not take either: nothing is saved, and the sign-ins that start within
// refusedAskFourWeeks after it ask for four weeks (LongLivedRefusedWithin).
var ErrLongLivedRefused = errors.New("claude refused a long-lived token")

// LongLivedRefusal is why a sign-in that asked for a long-lived token went on as a four-week one,
// kept in its token file (`long_lived_refused`) and listed with it: when, and the answer Claude
// gave, its status and its words (never a token: a refusal carries none, and a short life's answer
// is said by its life alone).
type LongLivedRefusal struct {
	At     string `json:"at"`
	Status int    `json:"status,omitempty"`
	Answer string `json:"answer,omitempty"`
}

// codeRefused reports whether the refusal is of the sign-in's code itself, not of a long-lived
// token: a 400 or 401 with the OAuth error invalid_grant, as Claude Code reads a pasted code it
// was refused (its 2.1.334 bundle's check of the code exchange). A four-week exchange of the same
// code would be refused the same, so none is sent, and the sign-in fails as any refused code's
// ("The sign-in code was not accepted"), never as a refused long-lived token.
func (r LongLivedRefusal) codeRefused() bool {
	return (r.Status == http.StatusBadRequest || r.Status == http.StatusUnauthorized) &&
		(r.Answer == "invalid_grant" || strings.HasPrefix(r.Answer, "invalid_grant:"))
}

// refusedAskFourWeeks is how long after a refused long-lived sign-in that could not go on (its
// code taken by neither exchange) the sign-ins that start ask for four weeks, so that the person's
// next try, and the rest of a renewal of several accounts, sign in. Each after it asks for a
// long-lived token again.
const refusedAskFourWeeks = time.Hour

// refusedWhole is the last refusal of a long-lived sign-in that could not go on, in memory.
var refusedWhole struct {
	sync.Mutex
	at      time.Time
	refusal LongLivedRefusal
}

// LongLivedRefusedWithin is the refusal of a long-lived sign-in that could not go on, while one
// came within refusedAskFourWeeks of now: a sign-in that starts then asks for four weeks, and
// keeps this refusal as why.
func LongLivedRefusedWithin(now time.Time) (LongLivedRefusal, bool) {
	refusedWhole.Lock()
	defer refusedWhole.Unlock()
	if refusedWhole.at.IsZero() || now.Sub(refusedWhole.at) >= refusedAskFourWeeks || now.Before(refusedWhole.at) {
		return LongLivedRefusal{}, false
	}
	return refusedWhole.refusal, true
}

// NoteLongLivedRefused keeps refusal as the last long-lived sign-in that could not go on, at now
// (a zero now forgets it).
func NoteLongLivedRefused(now time.Time, refusal LongLivedRefusal) {
	refusedWhole.Lock()
	defer refusedWhole.Unlock()
	refusedWhole.at = now
	refusedWhole.refusal = refusal
}

// devyreFourWeeksAfterRefusal goes on with a long-lived sign-in Claude refused (an answer that is
// not a token, whatever it says) as a four-week one: the same code exchanged without the year's
// life, as Claude Code's login exchanges it. Its token's scope is the one the consent asked
// (`user:inference`), so it renews with that scope and nothing asks its usage or profile, as with a
// short life's answer (devyreLongLivedTokenData). The refusal is logged with Claude's answer, and
// returned as why. Where the code was taken by the refused exchange, nothing is saved
// (ErrLongLivedRefused), and the sign-ins in the hour after ask for four weeks.
func (o *ClaudeAuth) devyreFourWeeksAfterRefusal(ctx context.Context, reqBody authorizationCodeExchangeRequest, refusal LongLivedRefusal) (tokenResponse, *LongLivedRefusal, error) {
	now := time.Now()
	refusal.At = now.UTC().Format(time.RFC3339)
	log.WithFields(log.Fields{"status": refusal.Status, "answer": refusal.Answer}).
		Warn("claude long-lived token refused: the sign-in goes on as a four-week one")
	reqBody.ExpiresIn = 0
	tokenResp, again, err := o.postCodeExchange(ctx, reqBody)
	if err == nil {
		return tokenResp, &refusal, nil
	}
	fields := log.Fields{"status": refusal.Status, "answer": refusal.Answer}
	if again != nil {
		fields["four_week_status"] = again.Status
		fields["four_week_answer"] = again.Answer
	} else {
		fields["four_week_error"] = err.Error()
	}
	log.WithFields(fields).Warn("claude long-lived token refused, and its code not taken for four weeks either: the sign-ins of the next hour ask for four weeks")
	NoteLongLivedRefused(now, refusal)
	return tokenResp, nil, fmt.Errorf("%w: status %d: %s", ErrLongLivedRefused, refusal.Status, refusal.Answer)
}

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
// answer decides the kind: one whose life is shorter than longLivedAtLeast and which carries a
// refresh token stays an ordinary sign-in, renewed with its granted scope, and why is returned (a
// four-week sign-in where a long-lived one was asked for, which its row says); nil otherwise.
func devyreLongLivedTokenData(data *ClaudeTokenData, answer tokenResponse, answeredAt time.Time) *LongLivedRefusal {
	life := int64(answer.ExpiresIn)
	data.Scope = strings.TrimSpace(answer.Scope)
	if data.Scope == "" {
		data.Scope = LongLivedScope
	}
	if life > 0 && time.Duration(life)*time.Second < longLivedAtLeast && data.RefreshToken != "" {
		return &LongLivedRefusal{
			At:     answeredAt.UTC().Format(time.RFC3339),
			Status: http.StatusOK,
			Answer: fmt.Sprintf("a token of %d hours with a refresh token", life/3600),
		}
	}
	if life <= 0 {
		life = LongLivedExpiresIn
	}
	ends := answeredAt.Add(time.Duration(life) * time.Second)
	data.LongLived = true
	data.Expire = ends.Format(time.RFC3339)
	data.RefreshTokenExpiresAt = tokenrefresh.FormatEnd(ends)
	data.RevocationToken = data.RefreshToken
	data.RefreshToken = ""
	return nil
}

// devyreLongLivedLookup replays what Claude Code's setup-token does after its exchange: one
// profile lookup with the new token, which an inference-only token may be refused (its own reads
// of the profile and the usage ask for `user:profile` first). Its identity wins where it answers,
// as a login's does, and what it says of the plan is kept (profilePlanOf): the only time such a
// token may read it. A refusal costs nothing, the identity being the token answer's. The router
// then logs the sign-in in one line (devyreLogLongLivedSignIn), which the first real one tells.
func (o *ClaudeAuth) devyreLongLivedLookup(ctx context.Context, data ClaudeTokenData, answer tokenResponse) (*OAuthProfile, map[string]any) {
	body, errFetch := o.fetchOAuthControlPlaneJSON(ctx, ProfileURL, data.AccessToken, "profile")
	var profile OAuthProfile
	if errFetch == nil {
		errFetch = json.Unmarshal(body, &profile)
	}
	devyreLogLongLivedSignIn(data, answer, errFetch)
	if errFetch != nil {
		return nil, nil
	}
	return &profile, profilePlanOf(body)
}

// devyreLogLongLivedSignIn says in one line what a sign-in that asked for a long-lived token got,
// never a token: its kind, its life and end, its scope, whether a refresh token and the account
// came with it, and whether the profile lookup after it answered (lookup, its error where it did
// not); for a four-week one, why (LongLivedRefusal). Its first reply's rate-limit headers are the
// conductor's line (logLongLivedReply): what the first real long-lived sign-in tells.
func devyreLogLongLivedSignIn(data ClaudeTokenData, answer tokenResponse, lookup error) {
	fields := log.Fields{
		"life_hours":            answer.ExpiresIn / 3600,
		"life_answered":         answer.ExpiresIn > 0,
		"scope":                 data.Scope,
		"refresh_token_given":   strings.TrimSpace(answer.RefreshToken) != "",
		"sign_in_end_answered":  answer.RefreshTokenExpiresIn != nil,
		"account_answered":      strings.TrimSpace(answer.Account.UUID) != "",
		"organization_answered": strings.TrimSpace(answer.Organization.UUID) != "",
		"profile_answered":      lookup == nil,
	}
	if lookup != nil {
		fields["profile_error"] = lookup.Error()
	}
	if !data.LongLived {
		if refused := data.LongLivedRefused; refused != nil {
			fields["refused_status"] = refused.Status
			fields["refused_answer"] = refused.Answer
		}
		log.WithFields(fields).Info("claude long-lived token not given: kept as a four-week sign-in that renews")
		return
	}
	if ends, ok := tokenrefresh.ParseEnd(data.RefreshTokenExpiresAt); ok {
		fields["ends_at"] = tokenrefresh.FormatEnd(ends)
		fields["life_days"] = int64(time.Until(ends).Hours()+1) / 24
	}
	log.WithFields(fields).Info("claude long-lived token made")
}

// profilePlanOf is what a profile body says of the plan, in its own shape (what Anvil reads a plan
// from: the organization's type, subscription status, rate-limit tier and plan name, and whether
// the account has Max or Pro); nil when it says none of it.
func profilePlanOf(body []byte) map[string]any {
	var raw struct {
		Organization map[string]any `json:"organization"`
		Account      map[string]any `json:"account"`
	}
	if json.Unmarshal(body, &raw) != nil {
		return nil
	}
	pick := func(from map[string]any, keys ...string) map[string]any {
		kept := map[string]any{}
		for _, key := range keys {
			if value, ok := from[key]; ok && value != nil {
				kept[key] = value
			}
		}
		return kept
	}
	organization := pick(raw.Organization, "organization_type", "subscription_status", "rate_limit_tier", "plan_display_name")
	account := pick(raw.Account, "has_claude_max", "has_claude_pro")
	if len(organization) == 0 && len(account) == 0 {
		return nil
	}
	return map[string]any{"organization": organization, "account": account}
}

// devyreRequireIdentity refuses a long-lived sign-in that named no account: its account's id and
// address, from the answer or the profile. The token it gave is revoked, never kept.
func (o *ClaudeAuth) devyreRequireIdentity(ctx context.Context, data ClaudeTokenData) error {
	if strings.TrimSpace(data.AccountUUID) != "" && strings.TrimSpace(data.Email) != "" {
		return nil
	}
	log.WithFields(log.Fields{
		"account_answered": strings.TrimSpace(data.AccountUUID) != "",
		"address_answered": strings.TrimSpace(data.Email) != "",
	}).Warn("claude long-lived token: the sign-in named no account; nothing is kept")
	grant := data.RevocationToken
	if grant == "" {
		grant = data.RefreshToken
	}
	o.RevokeLongLivedToken(ctx, "", data.AccessToken, grant)
	return ErrNoIdentity
}

// RefreshTokensWithScope is RefreshTokens asking for the scope the token was granted: an
// inference-only sign-in that renews (a short life's answer) asks for that scope, never more.
func (o *ClaudeAuth) RefreshTokensWithScope(ctx context.Context, account, refreshToken, scope string) (*ClaudeTokenData, error) {
	if strings.TrimSpace(scope) == "" {
		scope = ClaudeOAuthScope
	}
	return o.refreshTokens(ctx, account, refreshToken, scope)
}

// revokeRequest is a revocation's body, in the key order Claude Code's sign-out sends.
type revokeRequest struct {
	Token         string `json:"token"`
	TokenTypeHint string `json:"token_type_hint"`
	ClientID      string `json:"client_id"`
}

// RevokeLongLivedToken asks Claude to end a long-lived token, as a removal of its account does:
// its grant's refresh token where its answer gave one (what Claude Code's own sign-out sends, which
// RFC 7009 has end the access tokens of that grant too), and the token itself. A 200 proves
// nothing (RFC 7009 gives one for a token the server holds invalid, and maybe for one it does not
// revoke at all), so it reports the token ended only when a count of a message's tokens, asked with
// it just before, took it (200), and asked again after a 200 refuses it (401 or 403): one refused
// while the token still works proves nothing either, and the token reads as left. Each answer's status is logged, never a token. Claude Code never revokes a
// long-lived token itself: it points the person at claude.ai's settings for Claude Code (2.1.326
// and later).
func (o *ClaudeAuth) RevokeLongLivedToken(ctx context.Context, account, accessToken, revocationToken string) bool {
	before := 0
	if accessToken != "" {
		before = o.tokenAnswer(ctx, accessToken)
	}
	answered := false
	if revocationToken != "" && o.revoke(ctx, account, revocationToken, "refresh_token") == http.StatusOK {
		answered = true
	}
	if accessToken != "" && o.revoke(ctx, account, accessToken, "access_token") == http.StatusOK {
		answered = true
	}
	if !answered || accessToken == "" {
		return false
	}
	status := o.tokenAnswer(ctx, accessToken)
	ended := before == http.StatusOK && (status == http.StatusUnauthorized || status == http.StatusForbidden)
	log.WithFields(log.Fields{"auth_index": account, "before": before, "status": status, "ended": ended}).
		Info("claude long-lived token: asked with the token before and after its revocation")
	return ended
}

// tokenAnswer asks for a count of a message's tokens with token, as Claude Code asks it, and
// returns the answer's status, 0 when none came.
func (o *ClaudeAuth) tokenAnswer(ctx context.Context, token string) int {
	if o == nil || o.httpClient == nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(ctx, revokeTimeout)
	defer cancel()
	body := `{"model":"` + countTokensModel + `","messages":[{"role":"user","content":"foo"}]}`
	req, errRequest := http.NewRequestWithContext(ctx, http.MethodPost, CountTokensURL, strings.NewReader(body))
	if errRequest != nil {
		return 0
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Anthropic-Version", "2023-06-01")
	req.Header.Set("Anthropic-Beta", "oauth-2025-04-20,token-counting-2024-11-01")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, errDo := o.httpClient.Do(req)
	if errDo != nil {
		return 0
	}
	if errClose := resp.Body.Close(); errClose != nil {
		log.Errorf("failed to close the token count's answer: %v", errClose)
	}
	return resp.StatusCode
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
