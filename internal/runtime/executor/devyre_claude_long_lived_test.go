package executor

import (
	"context"
	"net/http"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const devyreTermsBody = `{"type":"error","error":{"type":"invalid_request_error","message":"We've updated our Consumer Terms and Privacy Policy. Please accept them in claude.ai to continue."}}`

// A Claude refusal notes the token its request carried, and a long-lived token's terms refusal is
// the account's, never the request's; a four-week sign-in's stays as it was.
func TestDevyreAClaudeRefusalSaysItsTokenAndALongLivedTokensTermsAreTheAccounts(t *testing.T) {
	long := &cliproxyauth.Auth{Provider: "claude", Metadata: map[string]any{"access_token": "devyre-test-long-lived", cliproxyauth.MetadataLongLived: true}}
	ctx := logging.WithResponseHeadersHolder(context.Background())
	refused := devyreClaudeRefusal(ctx, classifyClaudeUpstreamError(http.StatusBadRequest, http.Header{}, []byte(devyreTermsBody)), long, "devyre-test-long-lived")
	terms, ok := refused.(claudeAccountRefusal)
	if !ok || !terms.DevyreAccountRefusal() || terms.IsRequestScoped() || terms.StatusCode() != http.StatusBadRequest {
		t.Fatalf("refusal %T, want the account's terms refusal", refused)
	}
	if got := logging.TakeSentWith(ctx); got != cliproxyauth.TokenDigest("devyre-test-long-lived") {
		t.Fatalf("noted %q, want the digest of the token sent", got)
	}
	if logging.TakeSentWith(ctx) != "" {
		t.Fatal("the noted token was not forgotten once taken")
	}
	fourWeek := &cliproxyauth.Auth{Provider: "claude", Metadata: map[string]any{"access_token": "a", "refresh_token": "r"}}
	if _, terms := devyreClaudeRefusal(ctx, classifyClaudeUpstreamError(http.StatusBadRequest, http.Header{}, []byte(devyreTermsBody)), fourWeek, "a").(claudeAccountRefusal); terms {
		t.Fatal("a four-week sign-in's terms refusal was made the account's")
	}
	other := devyreClaudeRefusal(ctx, classifyClaudeUpstreamError(http.StatusBadRequest, http.Header{}, []byte(`{"error":{"message":"bad"}}`)), long, "devyre-test-long-lived")
	if _, terms := other.(claudeAccountRefusal); terms {
		t.Fatal("another 400 was made the account's")
	}
}
