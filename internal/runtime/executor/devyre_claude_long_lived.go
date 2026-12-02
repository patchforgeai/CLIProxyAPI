package executor

// devyre: what a Claude refusal says of the credential that met it (sdk/cliproxy/auth/
// devyre_long_lived.go). Each upstream refusal notes the digest of the access token its request
// was sent with, so an answer about a token a renewal replaced while the request was in flight is
// never taken for the credential's own (the attack on Anvil's long-lived tokens, finding 1: a late
// "OAuth token has been revoked" for the replaced token signed the new one out). And Claude's
// refusal of an account whose owner has not accepted its updated terms is the account's, not the
// request's, for a long-lived token, which nothing else can ask about its terms: another
// credential takes the request, and the router holds this one (finding 2).

import (
	"context"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// claudeTermsRefusal is Claude's refusal of a long-lived token's account until its owner accepts
// the updated terms: no request-invalid fault, so the next credential takes the request.
type claudeTermsRefusal struct {
	statusErr
}

// DevyreAccountRefusal reports that the refusal is the account's, never the request's.
func (claudeTermsRefusal) DevyreAccountRefusal() bool { return true }

// IsRequestScoped reports false: another account serves the same request.
func (claudeTermsRefusal) IsRequestScoped() bool { return false }

// devyreClaudeRefusal notes in the request's context which token the refused request carried
// (logging.NoteSentWith, which MarkResult takes), and makes a long-lived token's terms refusal the
// account's.
func devyreClaudeRefusal(ctx context.Context, err error, auth *cliproxyauth.Auth, token string) error {
	logging.NoteSentWith(ctx, cliproxyauth.TokenDigest(token))
	if refused, ok := err.(statusErr); ok && cliproxyauth.LongLived(auth) && cliproxyauth.ClaudeTermsRefusal(refused.code, refused.msg) {
		return claudeTermsRefusal{refused}
	}
	return err
}
