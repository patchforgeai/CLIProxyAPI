package management

// devyre: the long-lived tokens Claude refused, by account, kept in the auth folder across restarts
// (Anvil's round 5 attack on the fallback: kept in memory for an hour, "Try again to sign in for
// four weeks" held within that hour and that router's run alone). After Claude refuses an account's
// long-lived token (its sign-in went on as a four-week one, or failed with its code spent), that
// account's sign-ins on this router ask for four weeks for devyreFourWeeksFor; the first after it
// asks for a long-lived token again, once: refused again, another day of four weeks. A day, not
// until the next renewal: in that day come the person's tries again, the rest of a renewal of
// several accounts and the account's other consents here, none of which should meet the same
// refusal; and a four-week sign-in's next renewal comes weeks later, well after the day, so it asks
// for a long-lived token again, and a refusal Claude lifted is picked up then, one it keeps costing
// no consent (the four-week exchange goes on with the same code). An account is named by
// devyreAccountKey: a digest of its address, which the start's `for_account` carries (Anvil sends
// it for a sign-in of a named account), and which the token answer's address gives; a refusal is
// kept for the account that came back, or, its code spent and no account back, for the account the
// sign-in named; nothing for a sign-in that named none (an account added).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authseal"
	log "github.com/sirupsen/logrus"
)

// devyreLongLivedRefusalsFile is the refusals' file in the auth folder: not ending in .json, so
// neither the watcher nor a listing takes it for an auth file. Sealed as the token files are; it
// holds no token and no address, the accounts named by digests alone.
const devyreLongLivedRefusalsFile = ".devyre-long-lived-refusals"

// devyreFourWeeksFor is how long after Claude refused an account's long-lived token its sign-ins
// ask for four weeks.
const devyreFourWeeksFor = 24 * time.Hour

// devyreAnyAccount names a sign-in that names no account.
const devyreAnyAccount = "*"

// devyreForAccountQuery is the Claude start's account (devyreAccountKey of its address), opt-in.
const devyreForAccountQuery = "for_account"

// devyreLongLifeRefusedQuery is a Claude start's word that Claude refused the long life to an
// earlier consent of the sign-in sequence it is a step of (Anvil's renewal of several accounts on
// several computers), the refused exchange spending its code: this sign-in asks for four weeks at
// once, that refusal kept as why. Opt-in; Anvil sends it without `long_lived`, so a router before
// makes a four-week sign-in all the same.
const devyreLongLifeRefusedQuery = "long_life_refused"

var devyreAccountKeyPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// devyreAccountKey names an account in the refusals: the first 16 hex digits of the SHA-256 of its
// address, trimmed and lower-cased (what Anvil sends as `for_account`); devyreAnyAccount for none.
func devyreAccountKey(email string) string {
	address := strings.ToLower(strings.TrimSpace(email))
	if address == "" {
		return devyreAnyAccount
	}
	sum := sha256.Sum256([]byte(address))
	return hex.EncodeToString(sum[:])[:16]
}

// devyreForAccount reads `for_account`: the key it gives, devyreAnyAccount when absent, false
// (answered 400) for one that is not a key.
func devyreForAccount(c *gin.Context) (string, bool) {
	raw, present := c.GetQuery(devyreForAccountQuery)
	if !present || strings.TrimSpace(raw) == "" {
		return devyreAnyAccount, true
	}
	key := strings.ToLower(strings.TrimSpace(raw))
	if !devyreAccountKeyPattern.MatchString(key) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid for_account"})
		return "", false
	}
	return key, true
}

// devyreClaudeSignInKind reads what a Claude start asks for: a long-lived token (`long_lived`), for
// the account it names (`for_account`); and why it asks for four weeks instead, where it does
// (refusedBefore, kept as the four-week sign-in's why where the account asked for comes back:
// devyreNoteSignInKind). Within a day of Claude refusing that account's long-lived token, that
// refusal, with Claude's status and words; else, where the start says Claude refused the long life
// to an earlier sign-in of its sequence (`long_life_refused`; Anvil's round 15 of the convenience
// audit, A/B's F1: each account's first step of a renewal met the same refusal, its consent spent
// for nothing), a refusal of now, which no file keeps: the sequence's word is for its own sign-ins,
// and never holds the account's next ones here (the attack on round 7's sign-ins: a refusal never
// makes another account's sign-in a four-week one). ok is false where it answered 400.
func (h *Handler) devyreClaudeSignInKind(c *gin.Context) (longLived bool, refusedBefore *claude.LongLivedRefusal, forAccount string, ok bool) {
	longLived, ok = devyreClaudeLongLived(c)
	if !ok {
		return false, nil, "", false
	}
	forAccount, ok = devyreForAccount(c)
	if !ok {
		return false, nil, "", false
	}
	inSequence := false
	if raw, present := c.GetQuery(devyreLongLifeRefusedQuery); present {
		if raw != "1" && raw != "true" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid " + devyreLongLifeRefusedQuery})
			return false, nil, "", false
		}
		inSequence = true
	}
	// A sign-in that names no account is never made a four-week one for a refusal of another's
	// (devyreNoteSpentRefusal): only an account's own refusal holds its sign-ins.
	if (longLived || inSequence) && forAccount != devyreAnyAccount {
		if refusal, refused := h.devyreRefusals().within(forAccount, time.Now()); refused {
			log.WithFields(log.Fields{"refused_at": refusal.At, "status": refusal.Status, "answer": refusal.Answer}).
				Info("claude long-lived token: refused for this account within the day; this sign-in asks for four weeks")
			return false, &refusal, forAccount, true
		}
	}
	if inSequence {
		log.Info("claude long-lived token: refused to an earlier sign-in of its sequence; this sign-in asks for four weeks")
		return false, &claude.LongLivedRefusal{At: time.Now().UTC().Format(time.RFC3339)}, forAccount, true
	}
	return longLived, nil, forAccount, true
}

// devyreLongLivedRefusals are the refusals by account key, read from the auth folder once.
type devyreLongLivedRefusals struct {
	mu        sync.Mutex
	loaded    bool
	path      string
	byAccount map[string]claude.LongLivedRefusal
}

// devyreRefusals is the handler's refusals, read from its auth folder at first use.
func (h *Handler) devyreRefusals() *devyreLongLivedRefusals {
	r := &h.devyreState().refusals
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.loaded {
		r.loaded = true
		r.byAccount = make(map[string]claude.LongLivedRefusal)
		if h.cfg != nil && h.cfg.AuthDir != "" {
			r.path = filepath.Join(h.cfg.AuthDir, devyreLongLivedRefusalsFile)
			data, err := authseal.ReadFile(r.path)
			if err == nil {
				_ = json.Unmarshal(data, &r.byAccount)
			} else if !errors.Is(err, os.ErrNotExist) {
				log.Warnf("claude long-lived token: could not read the refusals kept: %v", err)
			}
		}
	}
	return r
}

// within is the refusal of key's long-lived token while its day of four weeks runs at now.
func (r *devyreLongLivedRefusals) within(key string, now time.Time) (claude.LongLivedRefusal, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	refusal, ok := r.byAccount[key]
	if !ok {
		return claude.LongLivedRefusal{}, false
	}
	at, err := time.Parse(time.RFC3339, refusal.At)
	if err != nil || now.Sub(at) >= devyreFourWeeksFor || now.Before(at.Add(-time.Minute)) {
		return claude.LongLivedRefusal{}, false
	}
	return refusal, true
}

// note keeps refusal for each key, at its time (now where it has none).
func (r *devyreLongLivedRefusals) note(refusal claude.LongLivedRefusal, now time.Time, keys ...string) {
	if refusal.At == "" {
		refusal.At = now.UTC().Format(time.RFC3339)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, key := range keys {
		r.byAccount[key] = refusal
	}
	r.saveLocked(now)
}

// forget lets go of the keys' refusals: a long-lived token was given.
func (r *devyreLongLivedRefusals) forget(now time.Time, keys ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false
	for _, key := range keys {
		if _, ok := r.byAccount[key]; ok {
			delete(r.byAccount, key)
			changed = true
		}
	}
	if changed {
		r.saveLocked(now)
	}
}

// saveLocked writes the refusals whose day still runs, the others let go of.
func (r *devyreLongLivedRefusals) saveLocked(now time.Time) {
	for key, refusal := range r.byAccount {
		if at, err := time.Parse(time.RFC3339, refusal.At); err != nil || now.Sub(at) >= devyreFourWeeksFor {
			delete(r.byAccount, key)
		}
	}
	if r.path == "" {
		return
	}
	if len(r.byAccount) == 0 {
		if err := os.Remove(r.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Warnf("claude long-lived token: could not let go of the refusals kept: %v", err)
		}
		return
	}
	if err := authseal.WriteJSON(r.path, r.byAccount, ""); err != nil {
		log.Warnf("claude long-lived token: could not keep the refusals: %v", err)
	}
}

// devyreNoteSignInKind keeps what a Claude sign-in that went through says of its account's
// long-lived token: one asked for four weeks for a refusal kept (refusedBefore) carries that
// refusal as why, where the account asked for came back (the carry's first attack, a nit: another
// account a wrong consent brought back was labelled with the asked account's refusal, though Claude
// never refused it a long-lived token); one that went on as a four-week one, Claude refusing the long-lived token,
// keeps the refusal for the account that came back alone, by its address (the attack on round 7's
// sign-ins, a minor: a sign-in for ada that brought zoe back kept zoe's refusal for ada too, whose
// next sign-in went on for four weeks, said as refused, though ada never was); a long-lived token
// given lets go of the refusals of the account that came back and of the account asked for.
func (h *Handler) devyreNoteSignInKind(bundle *claude.ClaudeAuthBundle, refusedBefore *claude.LongLivedRefusal, forAccount string) {
	if bundle == nil {
		return
	}
	now := time.Now()
	came := devyreAccountKey(bundle.TokenData.Email)
	switch {
	case refusedBefore != nil:
		if came == forAccount {
			bundle.TokenData.LongLivedRefused = refusedBefore
		}
	case bundle.TokenData.LongLivedRefused != nil:
		if came != devyreAnyAccount {
			h.devyreRefusals().note(*bundle.TokenData.LongLivedRefused, now, came)
		}
	case bundle.TokenData.LongLived:
		keys := []string{came}
		if forAccount != came {
			keys = append(keys, forAccount)
		}
		h.devyreRefusals().forget(now, keys...)
	}
}

// devyreNoteSpentRefusal keeps a refusal whose code the four-week exchange could not take (nothing
// saved, no account came back) for the account the sign-in was for (`for_account`), the only one
// it can be of. A sign-in that named none (an account added) keeps nothing: whose account was
// refused is not known, and a refusal kept for any account would make the next account added there
// a four-week sign-in, though Claude never refused it (the attack on round 7's sign-ins, a minor).
// Whether it was kept.
func (h *Handler) devyreNoteSpentRefusal(refusal claude.LongLivedRefusal, forAccount string) bool {
	if forAccount == devyreAnyAccount {
		log.Info("claude long-lived token: refused with its code spent for a sign-in that named no account; nothing kept")
		return false
	}
	h.devyreRefusals().note(refusal, time.Now(), forAccount)
	return true
}
