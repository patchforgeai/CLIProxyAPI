package executor

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// devyre: the count the carry's check and a revocation's proof ask with a long-lived token is the
// one a session's own count of that sign-in sends: one request, never a second copy of Claude
// Code's identity (round 6 of Anvil's convenience audit, F1: the check went out bare, with the
// OAuth beta alone). No request reaches a real host: each is answered here.

type devyreSentCount struct {
	method, url, body string
	header            http.Header
}

func devyreCountingContext(asked *[]devyreSentCount, status *int) context.Context {
	return context.WithValue(context.Background(), "cliproxy.roundtripper", roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		*asked = append(*asked, devyreSentCount{req.Method, req.URL.String(), string(raw), req.Header.Clone()})
		body := `{"input_tokens":8}`
		if *status != http.StatusOK {
			body = `{"type":"error","error":{"type":"authentication_error","message":"OAuth token has been revoked. Please obtain a new token."}}`
		}
		return &http.Response{
			StatusCode: *status,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	}))
}

// The request's identity, but what each request draws anew (its request id).
func devyreCountIdentity(sent devyreSentCount) http.Header {
	header := sent.header.Clone()
	for name := range header {
		if strings.EqualFold(name, "x-client-request-id") {
			delete(header, name)
		}
	}
	return header
}

func devyreHeaderValue(header http.Header, name string) string {
	for key, values := range header {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

func TestDevyreTheTokenCheckAsksAsASessionsOwnCount(t *testing.T) {
	// No list of the accounts' models yet: the count is asked on the fixed model.
	devyreCountStore(t, nil)
	var asked []devyreSentCount
	status := http.StatusOK
	ctx := devyreCountingContext(&asked, &status)
	cfg := &config.Config{}
	token := "sk-ant-oat01-devyre-made-up-for-the-test"

	// The carry's check, through the count the executor gives the auth package at its start.
	if got, ended := claudeauth.NewClaudeAuth(cfg).CheckLongLivedToken(ctx, token); got != http.StatusOK || ended != "" {
		t.Fatalf("check: %d %q, want 200 and nothing ended", got, ended)
	}
	// A session's own count, with that token as its sign-in.
	signIn := &cliproxyauth.Auth{
		ID: "claude-someone@example.com.json", Provider: "claude",
		Metadata: map[string]any{"type": "claude", "access_token": token},
	}
	if _, err := NewClaudeExecutor(cfg).CountTokens(ctx, signIn, cliproxyexecutor.Request{
		Model: devyreTokenCountModel, Payload: devyreTokenCountBody(devyreTokenCountModel),
	}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("claude")}); err != nil {
		t.Fatalf("a session's count: %v", err)
	}
	if len(asked) != 2 {
		t.Fatalf("%d requests, want the check's and the session's", len(asked))
	}
	check, own := asked[0], asked[1]
	if check.method != own.method || check.url != own.url || check.body != own.body {
		t.Fatalf("the check asked %s %s %s, a session's count %s %s %s", check.method, check.url, check.body, own.method, own.url, own.body)
	}
	if want, got := devyreCountIdentity(own), devyreCountIdentity(check); !equalHeaders(want, got) {
		t.Fatalf("the check's headers\n%v\nwant a session's count's\n%v", got, want)
	}
	// Claude Code's identity, never the bare shape the check had.
	for name, want := range map[string]string{
		"Authorization": "Bearer " + token,
		"x-app":         "cli",
	} {
		if got := devyreHeaderValue(check.header, name); got != want {
			t.Fatalf("%s: %q, want %q", name, got, want)
		}
	}
	if agent := devyreHeaderValue(check.header, "User-Agent"); !strings.HasPrefix(agent, "claude-cli/") {
		t.Fatalf("User-Agent %q, want Claude Code's", agent)
	}
	betas := devyreHeaderValue(check.header, "anthropic-beta")
	for _, beta := range []string{"claude-code-20250219", "oauth-2025-04-20", "token-counting-2024-11-01"} {
		if !strings.Contains(betas, beta) {
			t.Fatalf("betas %q lack %s", betas, beta)
		}
	}
	if !strings.HasPrefix(check.url, "https://api.anthropic.com/v1/messages/count_tokens") {
		t.Fatalf("asked %s, want Anthropic's count", check.url)
	}

	// A refusal: its status, and its words, which say how it ended.
	status = http.StatusUnauthorized
	if got, ended := claudeauth.NewClaudeAuth(cfg).CheckLongLivedToken(ctx, token); got != http.StatusUnauthorized || ended != tokenrefresh.KindRevoked {
		t.Fatalf("refused: %d %q, want 401 and revoked", got, ended)
	}
}

func equalHeaders(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for name, values := range a {
		other, ok := b[name]
		if !ok || strings.Join(values, "\x00") != strings.Join(other, "\x00") {
			return false
		}
	}
	return true
}
