package executor

// devyre: what a Claude refusal says of the credential that met it (sdk/cliproxy/auth/
// devyre_long_lived.go). Each upstream refusal notes the digest of the access token its request
// was sent with, so an answer about a token a renewal replaced while the request was in flight is
// never taken for the credential's own (the attack on Anvil's long-lived tokens, finding 1: a late
// "OAuth token has been revoked" for the replaced token signed the new one out). And Claude's
// refusal of an account, for terms its owner has not accepted or for its organization, is the
// account's, not the request's (sdk/cliproxy/auth/devyre_account_hold.go): another credential takes
// the request, and the router holds this one (finding 2).

import (
	"context"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// claudeAccountRefusal is Claude's refusal of the account that made the request (cliproxyauth
// ClaudeAccountRefused): no request-invalid fault, so the next credential takes the request.
type claudeAccountRefusal struct {
	statusErr
}

// DevyreAccountRefusal reports that the refusal is the account's, never the request's.
func (claudeAccountRefusal) DevyreAccountRefusal() bool { return true }

// IsRequestScoped reports false: another account serves the same request.
func (claudeAccountRefusal) IsRequestScoped() bool { return false }

// devyreClaudeRefusal notes in the request's context which token the refused request carried
// (devyreNoteSentWith), and makes a refusal of the account the account's.
func devyreClaudeRefusal(ctx context.Context, err error, auth *cliproxyauth.Auth, token string) error {
	devyreNoteSentWith(ctx, token)
	if refused, ok := err.(statusErr); ok && cliproxyauth.ClaudeAccountRefused(auth, refused.code, refused.msg) {
		return claudeAccountRefusal{refused}
	}
	return err
}

// devyreNoteSentWith notes in the request's context which token a refused request carried
// (logging.NoteSentWith, which MarkResult takes): on every refusal's path, a fast request's
// included, which returns before devyreClaudeRefusal (the second round's first nit).
func devyreNoteSentWith(ctx context.Context, token string) {
	logging.NoteSentWith(ctx, cliproxyauth.TokenDigest(token))
}
