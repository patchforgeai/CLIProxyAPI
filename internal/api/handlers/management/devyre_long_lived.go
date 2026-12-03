package management

// devyre: a long-lived Claude token is ended at Anthropic when the router lets go of it
// (devyre/README.md, "Long-lived Claude tokens"): when its account is removed (DELETE
// credentials, whose answer says whether it was: `long_lived_token`), and when a new sign-in of
// the account replaces it. Each lives a year otherwise, and a token minted again never retires the
// one before. Best effort: a removal or a sign-in never waits on more than revokeTimeout, nor
// fails for it.

import (
	"context"
	"encoding/json"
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

// devyreReplacedTokenLeftFor is how long a replaced token whose revocation could not be proved is
// listed (`replaced_token_left`), as Anvil keeps a removal's.
const devyreReplacedTokenLeftFor = 30 * 24 * time.Hour

// devyreReplacedToken is one token a new sign-in replaced, kept in the new sign-in's file until the
// router ends it (coreauth.MetadataReplacedTokens). One whose making is known (MadeAt) may serve on
// another computer of the account it was carried to (devyre_carry.go): it is held for them (Held),
// due at the backstop, until the supervising app releases it.
type devyreReplacedToken struct {
	AccessToken     string `json:"access_token"`
	RevocationToken string `json:"revocation_token,omitempty"`
	DueAt           string `json:"due_at"`
	MadeAt          string `json:"made_at,omitempty"`
	ReplacedAt      string `json:"replaced_at,omitempty"`
	Held            bool   `json:"held,omitempty"`
}

// devyreReplacedTokensOf reads the replaced tokens auth's file keeps.
func devyreReplacedTokensOf(auth *coreauth.Auth) []devyreReplacedToken {
	if auth == nil || auth.Metadata == nil {
		return nil
	}
	raw, errMarshal := json.Marshal(auth.Metadata[coreauth.MetadataReplacedTokens])
	if errMarshal != nil {
		return nil
	}
	var tokens []devyreReplacedToken
	if json.Unmarshal(raw, &tokens) != nil {
		return nil
	}
	kept := tokens[:0]
	for _, token := range tokens {
		if strings.TrimSpace(token.AccessToken) != "" || strings.TrimSpace(token.RevocationToken) != "" {
			kept = append(kept, token)
		}
	}
	return kept
}

// devyreSetReplacedTokens writes tokens into metadata, or takes the key out where none is left.
func devyreSetReplacedTokens(metadata map[string]any, tokens []devyreReplacedToken) {
	if len(tokens) == 0 {
		delete(metadata, coreauth.MetadataReplacedTokens)
		return
	}
	entries := make([]any, 0, len(tokens))
	for _, token := range tokens {
		entry := map[string]any{"access_token": token.AccessToken, "due_at": token.DueAt}
		if token.RevocationToken != "" {
			entry["revocation_token"] = token.RevocationToken
		}
		if token.MadeAt != "" {
			entry["made_at"] = token.MadeAt
		}
		if token.ReplacedAt != "" {
			entry["replaced_at"] = token.ReplacedAt
		}
		if token.Held {
			entry["held"] = true
		}
		entries = append(entries, entry)
	}
	metadata[coreauth.MetadataReplacedTokens] = entries
}

// devyreKeepReplacedTokens writes into record, a new sign-in of the credential named name (made
// here, or carried here: devyre_carry.go), the long-lived token it replaces, unless it kept that
// very token, with those the sign-in before had yet to end: saved with the new sign-in, so a router
// that stops before they are due ends them at its next start (devyreSettleReplacedTokens), where
// until 2026-12-02 a timer in memory alone ended them and a stop left them to their year. One whose
// making is known may serve on another computer of the account it was carried to, so it is held
// for them until the supervising app releases it (DevyreCarryRelease), devyreReplacedHeldFor at
// most; one of unknown making was never carried, and is due devyreReplacedTokenGrace from now.
func (h *Handler) devyreKeepReplacedTokens(record *coreauth.Auth, name, newAccessToken string, now time.Time) {
	if h == nil || h.authManager == nil || record == nil {
		return
	}
	existing, ok := h.authManager.GetByID(name)
	if !ok {
		return
	}
	tokens := devyreReplacedTokensOf(existing)
	if replaced := devyreLongLivedTokenFrom(existing); replaced != nil && replaced.accessToken != strings.TrimSpace(newAccessToken) {
		token := devyreReplacedToken{
			AccessToken:     replaced.accessToken,
			RevocationToken: replaced.revocationToken,
			DueAt:           now.Add(devyreReplacedTokenGrace).UTC().Format(time.RFC3339),
			ReplacedAt:      now.UTC().Format(time.RFC3339),
		}
		if madeAt, known := coreauth.LongLivedMadeAt(existing); known {
			token.MadeAt = claude.SignedInAtText(madeAt)
			token.Held = true
			token.DueAt = now.Add(devyreReplacedHeldFor).UTC().Format(time.RFC3339)
			log.WithField("auth_index", replaced.index).Info("claude long-lived token: the token a new sign-in replaced is held until no computer of the account serves with it")
		} else {
			log.WithField("auth_index", replaced.index).Infof("claude long-lived token: the token a new sign-in replaced is ended in %s", devyreReplacedTokenGrace)
		}
		tokens = append(tokens, token)
	}
	if len(tokens) == 0 {
		return
	}
	if record.Metadata == nil {
		record.Metadata = make(map[string]any)
	}
	devyreSetReplacedTokens(record.Metadata, tokens)
	if setter, okSetter := record.Storage.(interface{ SetMetadata(map[string]any) }); okSetter {
		setter.SetMetadata(record.Metadata)
	}
}

// devyreSettleReplacedTokens ends the replaced tokens each credential keeps that are due at now
// (the quota observer's tick, every minute, the first after a start included): each one an answer
// did not prove ended is noted as left (coreauth.MetadataReplacedTokenLeft), which the listing says
// for devyreReplacedTokenLeftFor, so Anvil tells the person where to end it, as it does a removal's.
// A note older than that is taken out.
func (h *Handler) devyreSettleReplacedTokens(ctx context.Context, now time.Time) {
	if h == nil || h.authManager == nil {
		return
	}
	for _, auth := range h.authManager.List() {
		if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") {
			continue
		}
		tokens := devyreReplacedTokensOf(auth)
		leftAt, hasLeft := devyreReplacedTokenLeftAt(auth)
		stale := hasLeft && now.Sub(leftAt) >= devyreReplacedTokenLeftFor
		var due, later []devyreReplacedToken
		for _, token := range tokens {
			at, errParse := time.Parse(time.RFC3339, token.DueAt)
			if errParse == nil && at.After(now) {
				later = append(later, token)
			} else {
				due = append(due, token)
			}
		}
		if len(due) == 0 && !stale {
			continue
		}
		left := false
		for _, token := range due {
			ended := h.devyreEndLongLivedToken(ctx, &devyreLongLivedToken{
				index:           auth.SignInIndex(),
				proxyURL:        auth.ProxyURL,
				accessToken:     token.AccessToken,
				revocationToken: token.RevocationToken,
			})
			log.WithFields(log.Fields{"auth_index": auth.SignInIndex(), "ended": ended}).
				Info("claude long-lived token: the token a new sign-in replaced was asked to end")
			left = left || !ended
		}
		current, ok := h.authManager.GetByID(auth.ID)
		if !ok || current == nil {
			continue
		}
		updated := current.Clone()
		metadata := make(map[string]any, len(updated.Metadata))
		for key, value := range updated.Metadata {
			metadata[key] = value
		}
		devyreSetReplacedTokens(metadata, later)
		if stale {
			delete(metadata, coreauth.MetadataReplacedTokenLeft)
		}
		if left {
			metadata[coreauth.MetadataReplacedTokenLeft] = now.UTC().Format(time.RFC3339)
		}
		updated.Metadata = metadata
		if _, errUpdate := h.authManager.Update(ctx, updated); errUpdate != nil {
			log.WithField("auth_index", auth.SignInIndex()).Warnf("claude long-lived token: could not keep what became of a replaced token: %v", errUpdate)
		}
	}
}

// devyreReplacedTokenLeftAt is when a replaced token of auth's was left (MetadataReplacedTokenLeft).
func devyreReplacedTokenLeftAt(auth *coreauth.Auth) (time.Time, bool) {
	if auth == nil {
		return time.Time{}, false
	}
	text, _ := auth.Metadata[coreauth.MetadataReplacedTokenLeft].(string)
	at, errParse := time.Parse(time.RFC3339, strings.TrimSpace(text))
	return at, errParse == nil
}

// devyreDeleteAuthFileByName is deleteAuthFileByName, which also ends the long-lived token the
// file held once it is gone, and the replaced ones it kept to end: ended is nil for a file that
// held none, else whether an answer said every one of them ended.
func (h *Handler) devyreDeleteAuthFileByName(ctx context.Context, name string) (deleted string, status int, ended *bool, err error) {
	var tokens []*devyreLongLivedToken
	if target := h.findAuthForDelete(name); target != nil {
		if token := devyreLongLivedTokenFrom(target); token != nil {
			tokens = append(tokens, token)
		}
		// The tokens a new sign-in replaced that it had yet to end (a removal within ten minutes of
		// a renewal): the file that kept them goes, so they are ended with it (the attack's third
		// round: they went with the file, still working, with no word).
		for _, replaced := range devyreReplacedTokensOf(target) {
			tokens = append(tokens, &devyreLongLivedToken{
				index:           target.SignInIndex(),
				proxyURL:        target.ProxyURL,
				accessToken:     replaced.AccessToken,
				revocationToken: replaced.RevocationToken,
			})
		}
	}
	deleted, status, err = h.deleteAuthFileByName(ctx, name)
	if err != nil || len(tokens) == 0 {
		return deleted, status, nil, err
	}
	// Ended only where every one of them was: any left makes the answer "left".
	said := true
	for _, token := range tokens {
		if !h.devyreEndLongLivedToken(ctx, token) {
			said = false
		}
	}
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
