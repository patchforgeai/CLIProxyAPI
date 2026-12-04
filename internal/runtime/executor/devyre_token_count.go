package executor

// devyre: the count the carry's check and a revocation's proof ask with a long-lived Claude token
// (internal/auth/claude devyre_long_lived.go TokenCount), asked as the router asks Claude Code's own
// counts: through CountTokens, with the token as an OAuth sign-in's, so its body, its identity
// headers (Claude Code's user agent, `x-app`, the Stainless headers, the beta list for an OAuth
// token's count) and its TLS are those of every count a session sends. Round 6 of Anvil's
// convenience audit, F1: the check went out bare, with the OAuth beta alone, a shape Claude Code
// never sends, and it decides whether a carried token replaces a working sign-in.
//
// It is asked on the cheapest model the account lists now (claudeaccountmodels), the fixed one only
// where no list names a model, and a 404 for the model asks the next one (round 9 of the audit,
// F5): on a fixed claude-haiku-4-5, the oldest model the accounts listed, a retired model would have
// read every check as unchecked (a newer token never replacing one that serves) and every removal's
// proof as a token left (the person told to revoke on claude.ai a token that may have ended).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// devyreTokenCountModel is the model the count is asked on where no list of the accounts' models
// names one (a router just started, a list Anthropic refused): one every plan served when it was
// chosen.
const devyreTokenCountModel = "claude-haiku-4-5"

// devyreTokenCountTries bounds the models one count is asked on: each 404 asks the next.
const devyreTokenCountTries = 4

// devyreTokenCountStore is the accounts' model lists the count's models come from; tests replace it.
var devyreTokenCountStore = claudeaccountmodels.Default

// devyreTokenCountBody is the count's message on model: Claude Code's own, which counts "foo" where
// it has no messages to count.
func devyreTokenCountBody(model string) []byte {
	quoted, _ := json.Marshal(model)
	return []byte(`{"model":` + string(quoted) + `,"messages":[{"role":"user","content":"foo"}]}`)
}

func init() { claudeauth.RegisterTokenCount(devyreCountTokensWith) }

// devyreTokenCountModels is what the count is asked on, in order: the models account's own list
// names, cheapest first (claudeaccountmodels.CheapestFirst); where it has none (no account named,
// one removed, or no answer yet), those every list of the router's Claude accounts names; then the
// fixed one, at most devyreTokenCountTries in all.
func devyreTokenCountModels(account string) []string {
	store := devyreTokenCountStore()
	var listed []string
	if learned, ok := store.Get(account); ok && strings.TrimSpace(account) != "" {
		listed = claudeaccountmodels.CheapestFirst(learned.Entries)
	}
	if len(listed) == 0 {
		listed = claudeaccountmodels.CheapestFirst(store.Everything())
	}
	models := make([]string, 0, devyreTokenCountTries)
	for _, model := range listed {
		if len(models) == devyreTokenCountTries-1 {
			break
		}
		if !strings.EqualFold(model, devyreTokenCountModel) {
			models = append(models, model)
		}
	}
	return append(models, devyreTokenCountModel)
}

// devyreCountTokensWith is claudeauth.TokenCount: the count asked with token through CountTokens,
// as a sign-in's of that token (Anthropic's own origin, through proxyURL where one is given), on the
// models account lists (devyreTokenCountModels), the next one after a 404 for one. Its answer's
// status, 0 where none came, and at most 4 KiB of a refusal's words.
func devyreCountTokensWith(ctx context.Context, cfg *config.Config, proxyURL, account, token string) (int, string) {
	status, words := 0, ""
	for _, model := range devyreTokenCountModels(account) {
		status, words = devyreCountTokensOn(ctx, cfg, proxyURL, token, model)
		// A 404 is the model's, never the token's: another is asked.
		if status != http.StatusNotFound || ctx.Err() != nil {
			return status, words
		}
	}
	return status, words
}

// devyreCountTokensOn asks the count on model once.
func devyreCountTokensOn(ctx context.Context, cfg *config.Config, proxyURL, token, model string) (int, string) {
	auth := devyreTokenCountAuth(proxyURL, token)
	_, err := NewClaudeExecutor(cfg).CountTokens(ctx, auth, cliproxyexecutor.Request{
		Model:   model,
		Payload: devyreTokenCountBody(model),
	}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("claude")})
	if err == nil {
		return http.StatusOK, ""
	}
	var answered interface{ StatusCode() int }
	if errors.As(err, &answered) && answered.StatusCode() > 0 {
		return answered.StatusCode(), tokenrefresh.Cut(strings.ToValidUTF8(err.Error(), ""), 4096)
	}
	return 0, ""
}

// devyreTokenCountAuth is the sign-in the count is asked as: token, an OAuth one, on Anthropic's own
// origin, held by no file.
func devyreTokenCountAuth(proxyURL, token string) *cliproxyauth.Auth {
	return &cliproxyauth.Auth{
		ID:       "devyre-token-count",
		Provider: "claude",
		ProxyURL: strings.TrimSpace(proxyURL),
		Metadata: map[string]any{"type": "claude", "access_token": token},
	}
}
