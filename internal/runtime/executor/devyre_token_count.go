package executor

// devyre: the count the carry's check and a revocation's proof ask with a long-lived Claude token
// (internal/auth/claude devyre_long_lived.go TokenCount), asked as the router asks Claude Code's own
// counts: through CountTokens, with the token as an OAuth sign-in's, so its body, its identity
// headers (Claude Code's user agent, `x-app`, the Stainless headers, the beta list for an OAuth
// token's count) and its TLS are those of every count a session sends. Round 6 of Anvil's
// convenience audit, F1: the check went out bare, with the OAuth beta alone, a shape Claude Code
// never sends, and it decides whether a carried token replaces a working sign-in.

import (
	"context"
	"errors"
	"net/http"
	"strings"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// devyreTokenCountModel is the model the count is asked on: one every plan serves.
const devyreTokenCountModel = "claude-haiku-4-5"

// devyreTokenCountBody is the count's message: Claude Code's own, which counts "foo" where it has no
// messages to count.
const devyreTokenCountBody = `{"model":"` + devyreTokenCountModel + `","messages":[{"role":"user","content":"foo"}]}`

func init() { claudeauth.RegisterTokenCount(devyreCountTokensWith) }

// devyreCountTokensWith is claudeauth.TokenCount: the count asked with token through CountTokens,
// as a sign-in's of that token (Anthropic's own origin, through proxyURL where one is given). Its
// answer's status, 0 where none came, and at most 4 KiB of a refusal's words.
func devyreCountTokensWith(ctx context.Context, cfg *config.Config, proxyURL, token string) (int, string) {
	auth := devyreTokenCountAuth(proxyURL, token)
	_, err := NewClaudeExecutor(cfg).CountTokens(ctx, auth, cliproxyexecutor.Request{
		Model:   devyreTokenCountModel,
		Payload: []byte(devyreTokenCountBody),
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
