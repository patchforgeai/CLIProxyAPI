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
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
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
// after it could not take either (the refused exchange spent it): nothing is saved, and the
// router's next sign-ins of that account ask for four weeks (the management handler keeps the
// refusal: LongLivedRefusedError carries it).
var ErrLongLivedRefused = errors.New("claude refused a long-lived token")

// ErrExchangeTemporary is a code exchange Claude answered with a 429 or a 5xx: a passing state,
// never a refusal of a long-lived token, so no four-week exchange is sent and nothing is kept of
// it; the sign-in fails, to be tried again.
var ErrExchangeTemporary = errors.New("claude could not answer the sign-in now")

// ErrNoTokenInAnswer is a code exchange Claude answered with a 200 that holds no token the router
// can read: the code may be spent, so it is never posted again, and the sign-in fails saying so.
var ErrNoTokenInAnswer = errors.New("claude's answer held no token")

// LongLivedRefusedError is ErrLongLivedRefused with the refusal it was (`errors.Is` it is
// ErrLongLivedRefused), for the caller to keep.
type LongLivedRefusedError struct {
	Refusal LongLivedRefusal
}

func (e *LongLivedRefusedError) Error() string {
	return fmt.Sprintf("%v: status %d: %s", ErrLongLivedRefused, e.Refusal.Status, e.Refusal.Answer)
}

// Is makes errors.Is(err, ErrLongLivedRefused) hold.
func (e *LongLivedRefusedError) Is(target error) bool { return target == ErrLongLivedRefused }

// LongLivedRefusal is why a sign-in that asked for a long-lived token went on as a four-week one,
// kept in its token file (`long_lived_refused`) and listed with it: when, and the answer Claude
// gave, its status and its words (never a token: a refusal carries none, and a short life's answer
// is said by its life alone). `kind` is what a code exchange's answer that is no token was
// (answerKindOf), for the exchange alone.
type LongLivedRefusal struct {
	At     string `json:"at"`
	Status int    `json:"status,omitempty"`
	Answer string `json:"answer,omitempty"`
	kind   answerKind
}

// answerKind is what a code exchange's answer that holds no token is (answerKindOf).
type answerKind int

const (
	// answerRefused: a 4xx other than 429 that refuses the request itself, not its code: with a
	// long-lived token's life asked for, Claude refusing that life, and the four-week exchange goes
	// on with the same code.
	answerRefused answerKind = iota
	// answerCodeRefused: a refusal of the code itself (a wrong paste, a code used or expired).
	answerCodeRefused
	// answerTemporary: a 429 or a 5xx, which passes.
	answerTemporary
	// answerNoToken: a 200 (or another status under 400) whose body holds no token the router can
	// read: the code may be spent.
	answerNoToken
)

// answerKindOf reads what a code exchange's answer that holds no token is, by its status and its
// raw body (Round 5's attack on the fallback: every such answer read as Claude refusing the
// long-lived token, a 429, a server's error, a bad code in Anthropic's own shape and an
// unreadable 200 among them).
func answerKindOf(status int, body []byte) answerKind {
	switch {
	// A 408 is the request's time running out on Claude's side, which passes as a 429 does (the
	// attack on round 7's sign-ins, a nit: it read as Claude refusing the long life).
	case status == http.StatusTooManyRequests || status == http.StatusRequestTimeout || status >= 500:
		return answerTemporary
	case status < 400:
		return answerNoToken
	case codeRefusedBody(status, body):
		return answerCodeRefused
	default:
		return answerRefused
	}
}

// codeRefusedBody reports whether a 400 or 401 refuses the code itself: the OAuth error
// invalid_grant, read from the raw `error` field (a top-level `code` beside it never stands in for
// it) or as Anthropic's nested error's type; or an invalid request whose words name the code, in
// the OAuth shape or Anthropic's own (`{"type":"error","error":{"type":"invalid_request_error",
// "message":"Invalid authorization code"}}`). Claude Code reads a pasted code it was refused so
// (its 2.1.334 bundle's check of the code exchange: a 400 or 401 with invalid_grant). A
// four-week exchange of such a code would be refused the same, so none is sent.
func codeRefusedBody(status int, body []byte) bool {
	if status != http.StatusBadRequest && status != http.StatusUnauthorized {
		return false
	}
	var answer map[string]any
	if json.Unmarshal(body, &answer) != nil {
		return false
	}
	text := func(value any) string {
		s, _ := value.(string)
		return strings.ToLower(strings.TrimSpace(s))
	}
	kind, words := "", text(answer["error_description"])
	switch e := answer["error"].(type) {
	case string:
		kind = text(e)
	case map[string]any:
		kind = text(e["type"])
		if kind == "" {
			kind = text(e["code"])
		}
		if message := text(e["message"]); message != "" {
			words = message
		}
	}
	switch kind {
	case "invalid_grant":
		return true
	case "invalid_request", "invalid_request_error":
		return namesTheCode(words)
	default:
		return false
	}
}

// namesTheCode reports whether an invalid request's words are about the code the sign-in brought
// (its code, its grant, its verifier), never about the life or the scope asked for.
func namesTheCode(words string) bool {
	if strings.Contains(words, "expires") || strings.Contains(words, "scope") || strings.Contains(words, "long-lived") {
		return false
	}
	return strings.Contains(words, "code") || strings.Contains(words, "grant") || strings.Contains(words, "verifier")
}

// exchangeError is the error a code exchange's answer that holds no token fails with: its kind's
// own (ErrExchangeTemporary, ErrNoTokenInAnswer), or err as it came.
func exchangeError(refusal *LongLivedRefusal, err error) error {
	if refusal == nil {
		return err
	}
	switch refusal.kind {
	case answerTemporary:
		return fmt.Errorf("%w (status %d: %s): %v", ErrExchangeTemporary, refusal.Status, refusal.Answer, err)
	case answerNoToken:
		return fmt.Errorf("%w (status %d): %v", ErrNoTokenInAnswer, refusal.Status, err)
	default:
		return err
	}
}

// devyreFourWeeksAfterRefusal goes on with a long-lived sign-in Claude refused (a 4xx other than
// 429 that refuses the request itself, not its code: answerRefused) as a four-week one: the same
// code exchanged without the year's life, as Claude Code's login exchanges it. Its token's scope
// is the one the consent asked (`user:inference`), so it renews with that scope and nothing asks
// its usage or profile, as with a short life's answer (devyreLongLivedTokenData). The refusal is
// logged with Claude's answer, and returned as why. Where the refused exchange spent the code (the
// four-week one refused as a refused code's), nothing is saved and the refusal comes back as a
// LongLivedRefusedError, for the router's next sign-ins of the account to ask for four weeks; a
// four-week exchange that meets a passing state, or no token, fails as that; one refused alike is
// no refusal of the long life, and fails as a refused exchange.
func (o *ClaudeAuth) devyreFourWeeksAfterRefusal(ctx context.Context, reqBody authorizationCodeExchangeRequest, refusal LongLivedRefusal) (tokenResponse, *LongLivedRefusal, error) {
	refusal.At = time.Now().UTC().Format(time.RFC3339)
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
	if again == nil || again.kind != answerCodeRefused {
		log.WithFields(fields).Warn("claude long-lived token refused, and the four-week exchange did not go through either")
		return tokenResp, nil, exchangeError(again, err)
	}
	log.WithFields(fields).Warn("claude long-lived token refused, its code spent: the next sign-ins of the account ask for four weeks")
	return tokenResp, nil, &LongLivedRefusedError{Refusal: refusal}
}

// tokenAnswerOf reads a 200's token answer: at the top as the token endpoint gives it, else under
// one other key whose object holds the token (`{"token":{"access_token":…},"expires_in":…}`), its
// fields over the top's. Which key is logged, never the token. False when no token is found: the
// code may be spent all the same, so the caller never posts it again (the attack on the fallback:
// a token under another key was posted for again, refused, and the token Claude minted left alive).
func tokenAnswerOf(body []byte) (tokenResponse, bool) {
	var answer tokenResponse
	if json.Unmarshal(body, &answer) == nil && strings.TrimSpace(answer.AccessToken) != "" {
		return answer, true
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return tokenResponse{}, false
	}
	keys := make([]string, 0, len(top))
	for key := range top {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		var inner map[string]json.RawMessage
		if json.Unmarshal(top[key], &inner) != nil {
			continue
		}
		if _, holds := inner["access_token"]; !holds {
			continue
		}
		merged := make(map[string]json.RawMessage, len(top)+len(inner))
		for name, value := range top {
			merged[name] = value
		}
		for name, value := range inner {
			merged[name] = value
		}
		raw, errMarshal := json.Marshal(merged)
		if errMarshal != nil {
			continue
		}
		var nested tokenResponse
		if json.Unmarshal(raw, &nested) == nil && strings.TrimSpace(nested.AccessToken) != "" {
			log.WithField("key", key).Warn("claude token answer: its token came under another key")
			return nested, true
		}
	}
	return tokenResponse{}, false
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

// RevokeOutcome is what asking Claude to end a long-lived token came to (RevokeLongLivedToken).
type RevokeOutcome int

const (
	// RevokeLeft: answered, and nothing proved it ended. It lives on until it is ended on
	// claude.ai, or its year passes.
	RevokeLeft RevokeOutcome = iota
	// RevokeEnded: an answer proved it ended.
	RevokeEnded
	// RevokeUnanswered: an answer it needed never came, or came as a 429, a 408 or a 5xx: nothing
	// is known of it, and it is asked again later (the carry's second attack: one failed attempt
	// let a token go for good).
	RevokeUnanswered
)

// passing reports whether a status is no answer to go by: none came (0), a 429, a 408 or a 5xx,
// as answerKindOf reads them.
func passing(status int) bool {
	return status == 0 || answerKindOf(status, nil) == answerTemporary
}

// RevokeLongLivedToken asks Claude to end a long-lived token, as a removal of its account does:
// its grant's refresh token where its answer gave one (what Claude Code's own sign-out sends, which
// RFC 7009 has end the access tokens of that grant too), and the token itself. A 200 proves
// nothing (RFC 7009 gives one for a token the server holds invalid, and maybe for one it does not
// revoke at all), so it reports the token ended only when a count of a message's tokens, asked with
// it just before, took it (200), and asked again after a 200 refuses it (401 or 403): one refused
// while the token still works proves nothing either, and the token reads as left. Where an answer
// it needed did not come, or came as one that passes, it reports so (RevokeUnanswered), never as
// left. Each answer's status is logged, never a token. Claude Code never revokes a long-lived
// token itself: it points the person at claude.ai's settings for Claude Code (2.1.326 and later).
func (o *ClaudeAuth) RevokeLongLivedToken(ctx context.Context, account, accessToken, revocationToken string) RevokeOutcome {
	if accessToken == "" && revocationToken == "" {
		return RevokeLeft
	}
	before, beforeEnded := 0, false
	if accessToken != "" {
		before, beforeEnded = o.tokenAnswerEnded(ctx, accessToken)
	}
	answered, unanswered := false, true
	for _, each := range []struct{ token, hint string }{{revocationToken, "refresh_token"}, {accessToken, "access_token"}} {
		if each.token == "" {
			continue
		}
		status := o.revoke(ctx, account, each.token, each.hint)
		answered = answered || status == http.StatusOK
		unanswered = unanswered && passing(status)
	}
	if beforeEnded {
		// Ended already, in the API's own words (revoked or expired): another computer holding the
		// same carried token revoked it first, or it was ended on claude.ai. That proves it ended,
		// as a refusal in other words does not (management devyre_carry.go).
		log.WithFields(log.Fields{"auth_index": account, "before": before, "ended": true}).
			Info("claude long-lived token: the API said it had ended before its revocation")
		return RevokeEnded
	}
	if !answered {
		if unanswered {
			return RevokeUnanswered
		}
		return RevokeLeft
	}
	if accessToken == "" {
		return RevokeLeft
	}
	status := o.tokenAnswer(ctx, accessToken)
	ended := before == http.StatusOK && (status == http.StatusUnauthorized || status == http.StatusForbidden)
	log.WithFields(log.Fields{"auth_index": account, "before": before, "status": status, "ended": ended}).
		Info("claude long-lived token: asked with the token before and after its revocation")
	switch {
	case ended:
		return RevokeEnded
	case passing(before) || passing(status):
		return RevokeUnanswered
	default:
		return RevokeLeft
	}
}

// tokenAnswer asks for a count of a message's tokens with token, as Claude Code asks it, and
// returns the answer's status, 0 when none came.
func (o *ClaudeAuth) tokenAnswer(ctx context.Context, token string) int {
	status, _ := o.tokenAnswerEnded(ctx, token)
	return status
}

// tokenAnswerEnded is tokenAnswer, and whether a refusal's words say the token ended for good
// (revoked or expired: coreauth.LongLivedEndedWords), read from at most 4 KiB of its body.
func (o *ClaudeAuth) tokenAnswerEnded(ctx context.Context, token string) (int, bool) {
	status, words := o.tokenAnswerRead(ctx, token)
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return status, false
	}
	_, ended := coreauth.LongLivedEndedWords(words)
	return status, ended
}

// CheckLongLivedToken asks once whether the API takes token, a long-lived token another computer
// of the account carried here, before it replaces one that serves (management devyre_carry.go): a
// count of a message's tokens, as RevokeLongLivedToken asks, never an inference. It reports the
// answer's status (0 for none), of which only a 200 proves the token works: a 429 can come from
// Anthropic's edge before the token is looked at, and a refusal of the account for its terms says
// nothing of the token (the carry's second attack: a 429 read as working replaced every working
// token with a revoked one). And where a refusal's words say the token ended for good, as what
// (tokenrefresh.KindRevoked or KindEnded), empty otherwise. Never the token in a log line.
func (o *ClaudeAuth) CheckLongLivedToken(ctx context.Context, token string) (status int, ended tokenrefresh.Kind) {
	status, words := o.tokenAnswerRead(ctx, token)
	devyreLogFirstAnswer("check", status, words, nil)
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		if kind, ok := coreauth.LongLivedEndedWords(words); ok {
			if kind != tokenrefresh.KindRevoked {
				kind = tokenrefresh.KindEnded
			}
			return status, kind
		}
	}
	return status, ""
}

// TokenCount asks Anthropic, with token (an OAuth one), for a count of a short message's tokens,
// the cheapest inference request: one a token of `user:inference` must be taken for (Claude
// Code's own `countTokens` asks it so, with OAuth, where it never asks the models list), refused
// (401) for a token Claude no longer takes, and spending none of the plan's usage. It returns the
// answer's status (0 when none came) and at most 4 KiB of a refusal's words. The executor gives it
// (runtime/executor devyre_token_count.go: RegisterTokenCount), as the router asks Claude Code's own
// counts: its body, its identity headers and its TLS. The carry's check and the proof of a
// revocation are so one request with Claude Code's own, never a second copy of its identity (round
// 6 of Anvil's convenience audit, F1: they went out bare, with the OAuth beta alone, a shape
// Claude Code never sends). account is the credential whose account the token is of (its ID, empty
// where none is known): the count is asked on the cheapest model that account lists now, another
// after a 404 for it (round 9 of the audit, F5: a fixed model, once retired, would have read every
// check as unchecked and every revocation as left).
type TokenCount func(ctx context.Context, cfg *config.Config, proxyURL, account, token string) (status int, words string)

var tokenCount TokenCount

// RegisterTokenCount gives the count the check and the proof of a revocation ask (TokenCount), as
// the package that sends Claude Code's own does at its start. Without one nothing is asked, and
// each reads as no answer.
func RegisterTokenCount(count TokenCount) { tokenCount = count }

// tokenAnswerRead asks the count with token (TokenCount), and returns the answer's status (0 when
// none came) and at most 4 KiB of a refusal's words.
func (o *ClaudeAuth) tokenAnswerRead(ctx context.Context, token string) (int, string) {
	count := tokenCount
	if o == nil || count == nil {
		return 0, ""
	}
	ctx, cancel := context.WithTimeout(ctx, revokeTimeout)
	defer cancel()
	return count(ctx, o.cfg, o.proxyURL, o.countFor, token)
}

// CountingFor names the credential whose account the tokens this checks or revokes are of (its
// ID), whose model list the count is asked on (TokenCount); without, every Claude account's.
func (o *ClaudeAuth) CountingFor(account string) *ClaudeAuth {
	if o != nil {
		o.countFor = strings.TrimSpace(account)
	}
	return o
}

// devyreFirstAnswers are the kinds of request about a long-lived token whose first answer since
// this start was logged (devyreLogFirstAnswer).
var devyreFirstAnswers sync.Map

// devyreLogFirstAnswer logs the first answer since this start to a kind of request about a
// long-lived token (the carry's check, a code exchange, a revocation) at info: its status and a
// refusal's words, never a token (a 200's body is never read into words). The first real carry on
// the person's computers so says what Anthropic answered, whatever came of it (round 6 of Anvil's
// convenience audit, F1: none of these requests had met Anthropic, and a refusal of the check was
// said by its status alone).
func devyreLogFirstAnswer(kind string, status int, words string, fields log.Fields) {
	if _, told := devyreFirstAnswers.LoadOrStore(kind, true); told {
		return
	}
	entry := log.Fields{"status": status}
	for key, value := range fields {
		entry[key] = value
	}
	if words = strings.Join(strings.Fields(strings.ToValidUTF8(words, "")), " "); words != "" {
		entry["words"] = tokenrefresh.Cut(words, 512)
	}
	log.WithFields(entry).Infof("claude long-lived token: the first %s since this start answered", kind)
}

// SignedInAtText is how a sign-in's time is kept (MetadataSignedInAt): RFC 3339 in UTC, to the
// millisecond, the same on every computer it is carried to.
func SignedInAtText(at time.Time) string {
	return at.UTC().Truncate(time.Millisecond).Format(time.RFC3339Nano)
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
		devyreLogFirstAnswer("revocation", 0, errDo.Error(), log.Fields{"token_type": hint})
		return 0
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("failed to close the revocation's answer: %v", errClose)
		}
	}()
	log.WithFields(log.Fields{"auth_index": account, "token_type": hint, "status": resp.StatusCode}).Info("claude long-lived token: revocation answered")
	words := ""
	if resp.StatusCode >= http.StatusBadRequest {
		if read, errRead := readClaudeOAuthResponseBody(resp); errRead == nil {
			words = tokenrefresh.AnswerWords(resp.StatusCode, read)
		}
	}
	devyreLogFirstAnswer("revocation", resp.StatusCode, words, log.Fields{"token_type": hint})
	return resp.StatusCode
}
