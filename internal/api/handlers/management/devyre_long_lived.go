package management

// devyre: a long-lived Claude token is ended at Anthropic when the router lets go of it
// (devyre/README.md, "Long-lived Claude tokens"): when its account is removed (DELETE
// credentials, whose answer says whether it was: `long_lived_token`), and when a new sign-in of
// the account replaces it. Each lives a year otherwise, and a token minted again never retires the
// one before. Best effort: a removal or a sign-in never waits on more than revokeTimeout, nor
// fails for it.

import (
	"context"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// devyreRevocationTimeout bounds what ending one long-lived token takes, both of its revocations.
const devyreRevocationTimeout = 5 * time.Second

// devyreLongLivedToken is what ending a long-lived token takes, read from its credential before
// the router lets go of it.
type devyreLongLivedToken struct {
	index           string
	proxyURL        string
	accessToken     string
	revocationToken string
}

// devyreLongLivedTokenFrom reads a long-lived credential's tokens; nil for any other credential.
func devyreLongLivedTokenFrom(auth *coreauth.Auth) *devyreLongLivedToken {
	if auth == nil || !coreauth.LongLived(auth) {
		return nil
	}
	text := func(key string) string {
		value, _ := auth.Metadata[key].(string)
		return strings.TrimSpace(value)
	}
	token := &devyreLongLivedToken{
		index:           auth.SignInIndex(),
		proxyURL:        auth.ProxyURL,
		accessToken:     text("access_token"),
		revocationToken: text(coreauth.MetadataRevocationToken),
	}
	if token.accessToken == "" && token.revocationToken == "" {
		return nil
	}
	return token
}

// devyreLongLivedTokenOf reads the long-lived token the router holds under name, if any.
func (h *Handler) devyreLongLivedTokenOf(name string) *devyreLongLivedToken {
	if h == nil || h.authManager == nil {
		return nil
	}
	auth, ok := h.authManager.GetByID(name)
	if !ok {
		return nil
	}
	return devyreLongLivedTokenFrom(auth)
}

// devyreEndLongLivedToken asks Anthropic to end token, and reports whether an answer said it did.
func (h *Handler) devyreEndLongLivedToken(ctx context.Context, token *devyreLongLivedToken) bool {
	if token == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), devyreRevocationTimeout)
	defer cancel()
	return devyreRevokeLongLived(ctx, h, token)
}

// devyreRevokeLongLived sends a long-lived token's revocations; tests replace it, so that none
// reaches Anthropic.
var devyreRevokeLongLived = func(ctx context.Context, h *Handler, token *devyreLongLivedToken) bool {
	service := claude.NewClaudeAuthWithProxyURL(h.cfg, token.proxyURL)
	return service.RevokeLongLivedToken(ctx, token.index, token.accessToken, token.revocationToken)
}

// devyreReplacedTokenGrace is how long the token a new sign-in replaced is left before it is ended:
// requests already sent with it finish first, a long turn's stream among them, and a late answer
// about it is never the new token's anyway (the request's result names the token it carried).
var devyreReplacedTokenGrace = 10 * time.Minute

// devyreEndReplacedLongLivedToken ends, once devyreReplacedTokenGrace passed, the long-lived token
// a new sign-in of the same credential replaced, unless the new sign-in kept that very token. A
// router that stops before then leaves it to its year, which its log says.
func (h *Handler) devyreEndReplacedLongLivedToken(replaced *devyreLongLivedToken, newAccessToken string) {
	if replaced == nil || replaced.accessToken == strings.TrimSpace(newAccessToken) {
		return
	}
	log.WithField("auth_index", replaced.index).Infof("claude long-lived token: the token a new sign-in replaced is ended in %s", devyreReplacedTokenGrace)
	time.AfterFunc(devyreReplacedTokenGrace, func() { h.devyreEndLongLivedToken(context.Background(), replaced) })
}

// devyreDeleteAuthFileByName is deleteAuthFileByName, which also ends the long-lived token the
// file held once it is gone: ended is nil for a file that held none, else whether an answer said
// the token ended.
func (h *Handler) devyreDeleteAuthFileByName(ctx context.Context, name string) (deleted string, status int, ended *bool, err error) {
	var token *devyreLongLivedToken
	if target := h.findAuthForDelete(name); target != nil {
		token = devyreLongLivedTokenFrom(target)
	}
	deleted, status, err = h.deleteAuthFileByName(ctx, name)
	if err != nil || token == nil {
		return deleted, status, nil, err
	}
	said := h.devyreEndLongLivedToken(ctx, token)
	return deleted, status, &said, nil
}

// devyreLongLivedAnswer is what a deletion's answer says of the long-lived token it held:
// `long_lived_token` "ended" (an answer said so) or "left" (none did: it lives on until it is
// ended on claude.ai, or its year passes); nothing for any other credential.
func devyreLongLivedAnswer(answer gin.H, ended *bool) gin.H {
	if ended == nil {
		return answer
	}
	if *ended {
		answer["long_lived_token"] = "ended"
	} else {
		answer["long_lived_token"] = "left"
	}
	return answer
}
