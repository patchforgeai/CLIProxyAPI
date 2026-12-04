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
	// account is the credential the token is of (its ID): the count that proves a revocation is
	// asked on a model its account lists (claude CountingFor).
	account string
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
		account:         auth.ID,
		proxyURL:        auth.ProxyURL,
		accessToken:     text("access_token"),
		revocationToken: text(coreauth.MetadataRevocationToken),
	}
	if token.accessToken == "" && token.revocationToken == "" {
		return nil
	}
	return token
}

// devyreEndLongLivedToken asks Anthropic to end token, and reports what came of it: ended, left
// (answered, nothing proved it ended) or unanswered (asked again later: devyreTryAgain).
func (h *Handler) devyreEndLongLivedToken(ctx context.Context, token *devyreLongLivedToken) claude.RevokeOutcome {
	if token == nil {
		return claude.RevokeLeft
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), devyreRevocationTimeout)
	defer cancel()
	return devyreRevokeLongLived(ctx, h, token)
}

// devyreRevokeLongLived sends a long-lived token's revocations; tests replace it, so that none
// reaches Anthropic.
var devyreRevokeLongLived = func(ctx context.Context, h *Handler, token *devyreLongLivedToken) claude.RevokeOutcome {
	service := claude.NewClaudeAuthWithProxyURL(h.cfg, token.proxyURL).CountingFor(token.account)
	return service.RevokeLongLivedToken(ctx, token.index, token.accessToken, token.revocationToken)
}

// devyreReplacedTokenGrace is how long the token a new sign-in replaced is left before it is ended:
// requests already sent with it finish first, a long turn's stream among them, and a late answer
// about it is never the new token's anyway (the request's result names the token it carried).
var devyreReplacedTokenGrace = 10 * time.Minute

// devyreRetryWaits is how long a token whose end got no answer waits before it is asked again, by
// how many times it was asked: the last one on, until devyreUnansweredFor passed since the first.
var devyreRetryWaits = []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour}

// devyreUnansweredFor is how long a token's end is asked again while no answer comes (a computer
// offline over a long weekend among them), past which it is left, and said so, as a token whose
// end an answer did not prove is.
const devyreUnansweredFor = 7 * 24 * time.Hour

// devyreTryAgain is when a token whose end got no answer, asked tries times before since triedSince
// (empty for its first), is asked again, and since when it is tried; false once it was tried
// devyreUnansweredFor: it is left then.
func devyreTryAgain(tries int, triedSince string, now time.Time) (string, string, bool) {
	since, errSince := time.Parse(time.RFC3339, triedSince)
	if errSince != nil {
		since = now
	}
	if now.Sub(since) >= devyreUnansweredFor {
		return "", "", false
	}
	wait := devyreRetryWaits[min(tries, len(devyreRetryWaits)-1)]
	return now.Add(wait).UTC().Format(time.RFC3339), since.UTC().Format(time.RFC3339), true
}

// devyreReplacedTokenLeftFor is how long a replaced token whose revocation could not be proved is
// listed (`replaced_token_left`), as Anvil keeps a removal's.
const devyreReplacedTokenLeftFor = 30 * 24 * time.Hour

// devyreReplacedToken is one token a new sign-in replaced, kept in the new sign-in's file until the
// router ends it (coreauth.MetadataReplacedTokens), at DueAt. A token another computer of the
// account may serve with is held in the ledger instead (devyre_held_tokens.go).
type devyreReplacedToken struct {
	AccessToken     string `json:"access_token"`
	RevocationToken string `json:"revocation_token,omitempty"`
	DueAt           string `json:"due_at"`
	MadeAt          string `json:"made_at,omitempty"`
	ReplacedAt      string `json:"replaced_at,omitempty"`
	// Tries is how many times its end got no answer, since TriedSince (devyreTryAgain).
	Tries      int    `json:"tries,omitempty"`
	TriedSince string `json:"tried_since,omitempty"`
	// Waits: one another computer may serve with that the ledger could not keep or name, due at the
	// backstop and ended then only once the token that replaced it served here (the carry's third
	// attack, a nit: it was ended at the backstop whether or not that one ever served).
	Waits bool `json:"waits,omitempty"`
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
		if token.Tries > 0 {
			entry["tries"], entry["tried_since"] = token.Tries, token.TriedSince
		}
		if token.Waits {
			entry["waits"] = true
		}
		entries = append(entries, entry)
	}
	metadata[coreauth.MetadataReplacedTokens] = entries
}

// devyreKeepReplacedTokens writes into record, a new sign-in of the credential named name (made
// here, or carried here: devyre_carry.go), the long-lived token it replaces, unless it kept that
// very token, with those the sign-in before had yet to end: saved with the new sign-in, so a router
// that stops before they are due ends them at its next start (devyreSettleReplacedTokens), where
// until 2026-12-02 a timer in memory alone ended them and a stop left them to their year. One a
// token carried here replaces, and one that may serve on another computer of the account
// (coreauth.SharedLongLived: carried here, or given out from here), is held in the ledger instead
// (devyre_held_tokens.go), tagged with the accounts it may serve under (carriedFor, the account a
// carry was made under, with those its file was shared under: coreauth.CarriedFor), until the
// supervising app releases it or the backstop: a carried token never proved it serves here, and
// the one it replaced is ended only once it has (the carry's second attack: an own token was ended
// ten minutes after a carried one replaced it, served or not). Any other, a sign-in's here, is due
// devyreReplacedTokenGrace from now. Where the ledger cannot keep it, or cannot name it (its making
// unknown), it stays in the file, due at the backstop, and waits then for the new one to serve here:
// never ended early.
func (h *Handler) devyreKeepReplacedTokens(record *coreauth.Auth, name, newAccessToken string, carried bool, carriedFor string, now time.Time) {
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
		madeAt, known := coreauth.LongLivedMadeAt(existing)
		held := carried || coreauth.SharedLongLived(existing)
		var accounts []string
		if carried {
			accounts = []string{carriedFor}
		}
		switch {
		case held && known && h.devyreHeld().hold(devyreHeldOf(existing, replaced, claude.SignedInAtText(madeAt), false, accounts, now)):
			log.WithField("auth_index", replaced.index).Info("claude long-lived token: the token it replaced is held until the new one served here and no computer of the account serves with the old one")
			token = devyreReplacedToken{}
		case held:
			if known {
				token.MadeAt = claude.SignedInAtText(madeAt)
			}
			token.DueAt = now.Add(devyreReplacedHeldFor).UTC().Format(time.RFC3339)
			token.Waits = true
			log.WithField("auth_index", replaced.index).Warn("claude long-lived token: the token it replaced could not be held in the ledger; ended at the backstop once the new one served here")
		default:
			log.WithField("auth_index", replaced.index).Infof("claude long-lived token: the token a new sign-in replaced is ended in %s", devyreReplacedTokenGrace)
		}
		if token.AccessToken != "" {
			tokens = append(tokens, token)
		}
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
// (the quota observer's tick, every minute, the first after a start included), one that waits for
// the token that replaced it once that one served here: each one an answer did not prove ended is
// noted as left (coreauth.MetadataReplacedTokenLeft), which the listing says for
// devyreReplacedTokenLeftFor, so Anvil tells the person where to end it, as it does a removal's. A
// note older than that is taken out.
func (h *Handler) devyreSettleReplacedTokens(ctx context.Context, now time.Time) {
	if h == nil || h.authManager == nil {
		return
	}
	// And the tokens held for the account's other computers that are due (devyre_held_tokens.go).
	defer h.devyreSettleHeld(ctx, now)
	for _, auth := range h.authManager.List() {
		if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") {
			continue
		}
		tokens := devyreReplacedTokensOf(auth)
		leftAt, hasLeft := devyreReplacedTokenLeftAt(auth)
		stale := hasLeft && now.Sub(leftAt) >= devyreReplacedTokenLeftFor
		var due, later []devyreReplacedToken
		served := !coreauth.LongLivedServedAt(auth).IsZero()
		for _, token := range tokens {
			at, errParse := time.Parse(time.RFC3339, token.DueAt)
			if (errParse == nil && at.After(now)) || (token.Waits && !served) {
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
			outcome := h.devyreEndLongLivedToken(ctx, &devyreLongLivedToken{
				index:           auth.SignInIndex(),
				account:         auth.ID,
				proxyURL:        auth.ProxyURL,
				accessToken:     token.AccessToken,
				revocationToken: token.RevocationToken,
			})
			log.WithFields(log.Fields{"auth_index": auth.SignInIndex(), "outcome": int(outcome)}).
				Info("claude long-lived token: the token a new sign-in replaced was asked to end")
			if outcome == claude.RevokeUnanswered {
				// No answer: asked again later, never let go for it.
				if dueAt, since, again := devyreTryAgain(token.Tries, token.TriedSince, now); again {
					token.DueAt, token.TriedSince, token.Tries = dueAt, since, token.Tries+1
					later = append(later, token)
					continue
				}
			}
			left = left || outcome != claude.RevokeEnded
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

// devyreDeleteMode is what a removal does with the long-lived tokens of the file it deletes
// (DELETE credentials; devyre/README.md, "A long-lived token on every computer").
type devyreDeleteMode int

const (
	// devyreDeleteEnds ends the file's token, and the replaced ones it kept to end: its account
	// removed from every computer, or from a router that carries none. The ledger's tokens of the
	// credential are ended by the supervising app's release, once no computer serves with them.
	devyreDeleteEnds devyreDeleteMode = iota
	// devyreDeleteHolds holds the file's token in the ledger where another computer of the account
	// may serve with it (coreauth.SharedLongLived), ending it at once otherwise: its account
	// removed here alone, or this computer leaving the account (`hold_token`; `keep_token`, which
	// until 2026-12-03 left a carried token at Anthropic unrecorded). The supervising app releases
	// it once no computer serves with it.
	devyreDeleteHolds
)

// devyreDeleteModeOf is the mode a DELETE credentials request asks for.
func devyreDeleteModeOf(c *gin.Context) devyreDeleteMode {
	set := func(key string) bool {
		value := strings.TrimSpace(c.Query(key))
		return value == "1" || value == "true"
	}
	if set("hold_token") || set("keep_token") {
		return devyreDeleteHolds
	}
	return devyreDeleteEnds
}

// devyreDeleteAuthFileByName is deleteAuthFileByName, which also does with the long-lived tokens
// the file held as mode says: ended once it is gone (and the replaced ones it kept to end, a
// removal within ten minutes of a renewal: the attack's third round, they went with the file,
// still working, with no word), or held in the ledger. Every replaced token the file kept to end
// is ended, at once or from the ledger once due: none goes with the file unended (the carry's
// first attack, m2). No removal ends a token the ledger holds: the app's release does, at once for
// a removal from every computer (DevyreCarryRelease `end`). An end that gets no answer is held in
// the ledger and asked again, as its own tokens are (devyreUnansweredOf; the carry's third attack,
// decision 3). A ledger that cannot be read fails no removal (its third attack, a nit): what it is
// to hold waits for it (devyreHeldLedger.hold); where nothing can keep it, one another computer may
// serve with is left, said so, never ended. said is "ended" where an answer said each ended, "left"
// where one is left, "held" where one is held (none left), and empty for a file that held no
// long-lived token.
func (h *Handler) devyreDeleteAuthFileByName(ctx context.Context, name string, mode devyreDeleteMode) (deleted string, status int, said string, err error) {
	var tokens []*devyreLongLivedToken
	var held []devyreHeldToken
	now := time.Now()
	target := h.findAuthForDelete(name)
	if target != nil {
		current := devyreLongLivedTokenFrom(target)
		madeAt, known := coreauth.LongLivedMadeAt(target)
		switch {
		case current == nil:
		case mode == devyreDeleteHolds && known && coreauth.SharedLongLived(target):
			held = append(held, devyreHeldOf(target, current, claude.SignedInAtText(madeAt), true, nil, now))
		default:
			tokens = append(tokens, current)
		}
		for _, replaced := range devyreReplacedTokensOf(target) {
			if mode == devyreDeleteHolds {
				held = append(held, devyreDueOf(target, replaced, now))
				continue
			}
			tokens = append(tokens, &devyreLongLivedToken{
				index:           target.SignInIndex(),
				account:         target.ID,
				proxyURL:        target.ProxyURL,
				accessToken:     replaced.AccessToken,
				revocationToken: replaced.RevocationToken,
			})
		}
	}
	ledger := h.devyreHeld()
	kept := ledger.hold(held...)
	left, holds := false, len(held) > 0
	if !kept {
		// Kept nowhere: one another computer may serve with is left, said so; the rest the file
		// kept to end are ended with it.
		holds = false
		for _, each := range held {
			if !each.Released {
				left = true
				continue
			}
			tokens = append(tokens, &devyreLongLivedToken{index: each.Index, account: each.Name, proxyURL: each.ProxyURL,
				accessToken: each.AccessToken, revocationToken: each.RevocationToken})
		}
		log.WithField("auth_index", target.SignInIndex()).Warn("claude long-lived token: the tokens to hold could not be kept anywhere")
	}
	deleted, status, err = h.deleteAuthFileByName(ctx, name)
	if err != nil {
		// Still in the file that stays: never held beside it, where a release would end it.
		if kept {
			ledger.unhold(held)
		}
		return deleted, status, "", err
	}
	for _, token := range tokens {
		switch h.devyreEndLongLivedToken(ctx, token) {
		case claude.RevokeEnded:
		case claude.RevokeUnanswered:
			if target != nil && ledger.hold(devyreUnansweredOf(target, token, now)) {
				holds = true
				continue
			}
			left = true
		default:
			left = true
		}
	}
	switch {
	case left:
		said = "left"
	case holds:
		said = "held"
	case len(tokens) > 0:
		said = "ended"
	}
	return deleted, status, said, nil
}

// devyreLongLivedAnswer is what a deletion's answer says of the long-lived token it held:
// `long_lived_token` "ended" (an answer said so), "left" (none did: it lives on until it is ended
// on claude.ai, or its year passes) or "held" (held for the account's other computers, or to ask
// its end again: the ledger says what becomes of it); nothing for any other credential.
func devyreLongLivedAnswer(answer gin.H, said string) gin.H {
	if said != "" {
		answer["long_lived_token"] = said
	}
	return answer
}
