package management

// devyre: the long-lived Claude tokens this router holds for the account's other computers
// (devyre/README.md, "A long-lived token on every computer"). A token that may serve on another
// computer of the account (carried here, or given out from here: coreauth.SharedLongLived) is held
// when a newer one replaces it here, as is every token a carried one replaces
// (devyreKeepReplacedTokens), and when its account is removed here alone, or this computer leaves
// the account (DELETE credentials `hold_token`). It is held in a ledger of its own in the auth
// folder, sealed as the token files are, which outlives the token file: no removal of the account
// here ends a token another computer serves with (the attack on the carry's first round, M2), and
// no removal lets one go unended (its m1 and m2). Each is tagged with the cloud accounts it may
// serve under (`for`: coreauth.CarriedFor), so that the supervising app releases none it holds for
// an account this computer left (the carry's second attack, finding 4). Only the app's release ends
// one (DevyreCarryRelease: no computer of the account serves with it any more, and for a replaced
// one, the token that replaced it served here; or, `end`, the person removed its account from every
// computer, which ends it at once), or the backstop, devyreReplacedHeldFor after it was held, never
// in the first devyreHeldStartGrace of a run (the app says what it knows first). While another
// computer of the account serves with one, the app says so (`renew`), and its backstop is put off
// by as long. One held for an account this computer left the app marks so (DevyreCarryMark): it
// is renewed no more, and at the backstop forgotten, never ended, its token let go of: the old
// account's computers hold it and end it themselves (the carry's third attack, decision 4). A
// released token is ended once due (a replaced one ten minutes after it was replaced, so requests
// sent with it here finish first) at the quota observer's tick; one whose end got no answer is asked
// again after a wait that grows (devyreTryAgain), and one whose end an answer did not prove, or that
// got none for devyreUnansweredFor, is listed as left for devyreReplacedTokenLeftFor, its token let
// go of, so the app tells the person where to end it. A ledger that cannot be read (damaged, or a
// moment's read failure) fails no removal: what it would hold waits in a file of its own beside it
// (devyreHeldPendingFile) and joins it once it reads. Never a token in a log line: each is named by
// its credential's index alone.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authseal"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// devyreHeldStartGrace is how long after the router starts no held token is ended at its backstop:
// a router that was off past a token's backstop hears from the app first whether another computer
// serves with it.
const devyreHeldStartGrace = time.Hour

// devyreRouterStarted is when this router started (devyreHeldStartGrace).
var devyreRouterStarted = time.Now()

// devyreHeldTokensFile is the ledger's file in the auth folder: a dot file without `.json`, so
// neither the watcher nor a listing takes it for an auth file.
const devyreHeldTokensFile = ".devyre-held-tokens"

// devyreHeldPendingFile holds what the ledger is to hold while its own file cannot be read, until
// it reads (devyreHeldLedger.hold): never listed, released or ended before then.
const devyreHeldPendingFile = ".devyre-held-tokens-pending"

// devyreHeldReadAgain is how long after a failed read of the ledger it is read again.
const devyreHeldReadAgain = time.Minute

// devyreHeldToken is one token the ledger holds, of the credential it was the token of (Name).
type devyreHeldToken struct {
	Name            string `json:"name"`
	AccessToken     string `json:"access_token,omitempty"`
	RevocationToken string `json:"revocation_token,omitempty"`
	// MadeAt is when it was made (claude.SignedInAtText): its name among the computers.
	MadeAt   string `json:"made_at"`
	Index    string `json:"index,omitempty"`
	ProxyURL string `json:"proxy_url,omitempty"`
	HeldAt   string `json:"held_at"`
	// DueAt is when it is ended: the backstop while held, its grace's end once released.
	DueAt    string `json:"due_at"`
	Released bool   `json:"released,omitempty"`
	// Removed: held as its account was removed here alone, not as a newer token replaced it.
	Removed bool `json:"removed,omitempty"`
	// LeftAt is when its end could not be proved: it lives on at Anthropic, its token let go of.
	LeftAt string `json:"left_at,omitempty"`
	// For is the cloud accounts it may serve under (coreauth.CarriedFor): the app releases none
	// held for an account it is not in.
	For []string `json:"for,omitempty"`
	// Forget: held for a cloud account this computer left (DevyreCarryMark): renewed no more, and
	// at the backstop forgotten, never ended.
	Forget bool `json:"forget,omitempty"`
	// Tries is how many times its end got no answer, since TriedSince (devyreTryAgain).
	Tries      int    `json:"tries,omitempty"`
	TriedSince string `json:"tried_since,omitempty"`
	// What its file said of it besides, for a replaced one put back in its file
	// (DevyreCarryRestore): when it ends, its scope, and whether it was carried here or given out.
	Expire     string `json:"expired,omitempty"`
	EndsAt     string `json:"ends_at,omitempty"`
	Scope      string `json:"scope,omitempty"`
	CarriedIn  bool   `json:"carried_in,omitempty"`
	CarriedOut bool   `json:"carried_out,omitempty"`
}

// digest is the token's digest as the computers compare it (coreauth.CarriedTokenDigest).
func (t devyreHeldToken) digest() string {
	return coreauth.CarriedTokenDigest(t.AccessToken)
}

// names reports whether t is the token of credential name made at madeAt, of digest where given.
func (t devyreHeldToken) names(name string, madeAt time.Time, digest string) bool {
	at, errAt := time.Parse(time.RFC3339Nano, t.MadeAt)
	return errAt == nil && strings.EqualFold(t.Name, name) && coreauth.SameMadeAt(at, madeAt) &&
		(digest == "" || t.digest() == digest)
}

// same reports whether a and b are one entry of the ledger.
func (t devyreHeldToken) same(other devyreHeldToken) bool {
	return t.Name == other.Name && t.MadeAt == other.MadeAt && t.AccessToken == other.AccessToken
}

// devyreHeldLedger is the ledger of one router, read from its auth folder.
type devyreHeldLedger struct {
	mu     sync.Mutex
	loaded bool
	// unreadable: the file is there and could not be read (a moment's read failure, or another
	// key sealed it): nothing is written over it, and what it is to hold waits in the pending file
	// until it reads, tried again devyreHeldReadAgain after each failure (readAt).
	unreadable bool
	readAt     time.Time
	path       string
	tokens     []devyreHeldToken
	// settling is held while tokens are asked to end, by the tick or a release that ends one at
	// once: never two asks of one token.
	settling sync.Mutex
}

// devyreHeld is the handler's ledger, read from its auth folder at first use, and read again while
// it could not be.
func (h *Handler) devyreHeld() *devyreHeldLedger {
	l := &h.devyreState().held
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.loaded && h.cfg != nil && h.cfg.AuthDir != "" {
		l.path = filepath.Join(h.cfg.AuthDir, devyreHeldTokensFile)
	}
	if l.path != "" && (!l.loaded || (l.unreadable && time.Since(l.readAt) >= devyreHeldReadAgain)) {
		l.readLocked()
	}
	l.loaded = true
	return l
}

// readLocked reads the ledger's file, and once it reads, takes in what waited in the pending one.
// A file that will never read with this run's key is set aside, never written over, and a new
// ledger begun from what waited: one that opens but holds no ledger (damaged), or one sealed with
// a key the router no longer has (a keychain reset: the carry's fourth attack, minor 2, where every
// hold then waited in the pending file for good). One that cannot be read for a moment (a lock,
// no permission), or a sealed one while the router runs with no key at all, is read again later.
func (l *devyreHeldLedger) readLocked() {
	l.readAt = time.Now()
	var tokens []devyreHeldToken
	data, err := authseal.ReadFile(l.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err == nil:
		if errJSON := json.Unmarshal(data, &tokens); errJSON != nil {
			if !l.setAsideLocked("were damaged", errJSON) {
				return
			}
			tokens = nil
		}
	case errors.Is(err, authseal.ErrSealed) && authseal.Enabled():
		if !l.setAsideLocked("were sealed with a key this run does not have", err) {
			return
		}
	default:
		l.unreadable = true
		log.Warnf("claude long-lived token: the tokens held for the account's other computers could not be read: %v", err)
		return
	}
	l.unreadable = false
	l.tokens = tokens
	pending, errPending := l.readPendingLocked()
	if errPending != nil || len(pending) == 0 {
		return
	}
	l.tokens = append(l.tokens, pending...)
	if l.saveLocked() {
		_ = os.Remove(l.pendingPath())
		log.WithField("held", len(pending)).Info("claude long-lived token: the tokens that waited for the ledger to read are held in it")
		return
	}
	l.tokens = tokens
}

// setAsideLocked renames the ledger's file aside (`.damaged-<time>`), never written over, so a new
// one is begun; false, the ledger left unreadable, where it could not be.
func (l *devyreHeldLedger) setAsideLocked(why string, err error) bool {
	aside := l.path + ".damaged-" + l.readAt.UTC().Format("20060102T150405Z")
	if errAside := os.Rename(l.path, aside); errAside != nil {
		l.unreadable = true
		log.Warnf("claude long-lived token: the tokens held for the account's other computers could not be read: %v", err)
		return false
	}
	log.Warnf("claude long-lived token: the tokens held for the account's other computers %s, set aside: %v", why, err)
	return true
}

func (l *devyreHeldLedger) pendingPath() string {
	return filepath.Join(filepath.Dir(l.path), devyreHeldPendingFile)
}

// readPendingLocked is what waits for the ledger to read; none for no file.
func (l *devyreHeldLedger) readPendingLocked() ([]devyreHeldToken, error) {
	data, err := authseal.ReadFile(l.pendingPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var pending []devyreHeldToken
	if errJSON := json.Unmarshal(data, &pending); errJSON != nil {
		return nil, errJSON
	}
	return pending, nil
}

// hold keeps tokens, and reports whether it could: in the ledger, or while it cannot be read, in
// the pending file beside it; false where neither can be written, or there is no auth folder.
func (l *devyreHeldLedger) hold(tokens ...devyreHeldToken) bool {
	if len(tokens) == 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path == "" {
		return false
	}
	if l.unreadable {
		pending, err := l.readPendingLocked()
		if err != nil {
			return false
		}
		if errWrite := authseal.WriteJSON(l.pendingPath(), append(pending, tokens...), ""); errWrite != nil {
			log.Warnf("claude long-lived token: could not keep the tokens held for the account's other computers: %v", errWrite)
			return false
		}
		log.WithField("held", len(tokens)).Warn("claude long-lived token: the ledger could not be read; the tokens to hold wait for it")
		return true
	}
	before := l.tokens
	l.tokens = append(append([]devyreHeldToken(nil), l.tokens...), tokens...)
	if !l.saveLocked() {
		l.tokens = before
		return false
	}
	return true
}

// unhold takes tokens out of the ledger, or of the pending file, held for a removal that failed:
// still in the file that stays, never held beside it, where a release would end it.
func (l *devyreHeldLedger) unhold(tokens []devyreHeldToken) {
	if len(tokens) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	without := func(from []devyreHeldToken) ([]devyreHeldToken, bool) {
		kept, changed := from[:0:0], false
		for _, token := range from {
			gone := false
			for _, each := range tokens {
				gone = gone || token.same(each)
			}
			changed = changed || gone
			if !gone {
				kept = append(kept, token)
			}
		}
		return kept, changed
	}
	if kept, changed := without(l.tokens); changed {
		l.tokens = kept
		l.saveLocked()
	}
	if pending, err := l.readPendingLocked(); err == nil {
		if kept, changed := without(pending); changed {
			if len(kept) == 0 {
				_ = os.Remove(l.pendingPath())
			} else {
				_ = authseal.WriteJSON(l.pendingPath(), kept, "")
			}
		}
	}
}

// devyreReleaseAs is what the app's release asks of a held token (DevyreCarryRelease).
type devyreReleaseAs int

const (
	// devyreReleaseOnceDue: no computer of the account serves with it: ended once due.
	devyreReleaseOnceDue devyreReleaseAs = iota
	// devyreReleaseRenew: another computer serves with it: held devyreReplacedHeldFor from now.
	devyreReleaseRenew
	// devyreReleaseEnd: the person removed its account from every computer: ended at once.
	devyreReleaseEnd
)

// release lets go of the held tokens of credential name made at madeAt (of digest, where given), as
// how says: each due at its grace's end from when it was held, a removal's at once; at once (end);
// or held devyreReplacedHeldFor from now (renew). Each is one the app holds for the account this
// computer is in again (Forget no more). The tokens it released or renewed; an error where that
// could not be kept.
func (l *devyreHeldLedger) release(name string, madeAt time.Time, digest string, how devyreReleaseAs, now time.Time) ([]devyreHeldToken, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var released []devyreHeldToken
	before := append([]devyreHeldToken(nil), l.tokens...)
	for i := range l.tokens {
		token := &l.tokens[i]
		if token.Released || token.LeftAt != "" || !token.names(name, madeAt, digest) {
			continue
		}
		token.Forget = false
		token.releaseAs(how, now)
		released = append(released, *token)
	}
	if len(released) > 0 && !l.saveLocked() {
		l.tokens = before
		return nil, errors.New("the release could not be kept")
	}
	return released, nil
}

// releaseAs releases the token as how asks at now: held another backstop (renew), or to end at once
// (end), or once due (a replaced one's grace from when it was held, a removal's at once).
func (t *devyreHeldToken) releaseAs(how devyreReleaseAs, now time.Time) {
	if how == devyreReleaseRenew {
		t.DueAt = now.Add(devyreReplacedHeldFor).UTC().Format(time.RFC3339)
		return
	}
	due := now
	if held, errHeld := time.Parse(time.RFC3339, t.HeldAt); errHeld == nil && how == devyreReleaseOnceDue &&
		!t.Removed && held.Add(devyreReplacedTokenGrace).After(now) {
		due = held.Add(devyreReplacedTokenGrace)
	}
	t.Released = true
	t.DueAt = due.UTC().Format(time.RFC3339)
}

// mark marks the held tokens of credential name made at madeAt (of digest, where given) as held
// for a cloud account this computer left (forget), or, back in it, as held for it again; and one
// held for no account in particular (a fork before `for`) as held for account, where given. One of
// this computer's own that was never shared (neither carried in nor given out) is released to end
// once due instead of forgotten: no other computer holds it, so none would ever end it (the
// carry's fourth attack). How many it changed, and an error where that could not be kept.
func (l *devyreHeldLedger) mark(name string, madeAt time.Time, digest string, forget bool, account string) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	marked := 0
	before := append([]devyreHeldToken(nil), l.tokens...)
	for i := range l.tokens {
		token := &l.tokens[i]
		tags := account != "" && len(token.For) == 0
		if token.Released || token.LeftAt != "" || (token.Forget == forget && !tags) || !token.names(name, madeAt, digest) {
			continue
		}
		if forget && !token.CarriedIn && !token.CarriedOut {
			token.releaseAs(devyreReleaseOnceDue, time.Now())
		} else {
			token.Forget = forget
		}
		if tags {
			token.For = []string{account}
		}
		marked++
	}
	if marked > 0 && !l.saveLocked() {
		l.tokens = before
		return 0, errors.New("the mark could not be kept")
	}
	return marked, nil
}

// take takes out of the ledger the replaced token of credential name made at madeAt (of digest,
// where given) that it holds still, to go back into its file (DevyreCarryRestore); false for none.
// Never one held for a cloud account this computer left (Forget): that account's computers own it.
func (l *devyreHeldLedger) take(name string, madeAt time.Time, digest string) (devyreHeldToken, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, token := range l.tokens {
		if token.Released || token.LeftAt != "" || token.Removed || token.Forget || !token.names(name, madeAt, digest) {
			continue
		}
		before := l.tokens
		l.tokens = append(append([]devyreHeldToken(nil), l.tokens[:i]...), l.tokens[i+1:]...)
		if !l.saveLocked() {
			l.tokens = before
			return devyreHeldToken{}, false
		}
		return token, true
	}
	return devyreHeldToken{}, false
}

// due is every token to end at now: released and past its grace, or held past the backstop once
// the router ran devyreHeldStartGrace, but one held for an account this computer left (Forget),
// which is forgotten then instead (forgotten).
func (l *devyreHeldLedger) due(now time.Time) (due, forgotten []devyreHeldToken) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, token := range l.tokens {
		if token.LeftAt != "" || (!token.Released && now.Sub(devyreRouterStarted) < devyreHeldStartGrace) {
			continue
		}
		if at, errAt := time.Parse(time.RFC3339, token.DueAt); errAt != nil || !at.After(now) {
			if token.Forget && !token.Released {
				forgotten = append(forgotten, token)
				continue
			}
			due = append(due, token)
		}
	}
	return due, forgotten
}

// settled takes what ending the tokens due said: each ended goes, each left is kept as left
// (its token let go of), each retried is due again as it says, and left ones past
// devyreReplacedTokenLeftFor go.
func (l *devyreHeldLedger) settled(ended, left, retried []devyreHeldToken, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	changed := false
	kept := l.tokens[:0:0]
	for _, token := range l.tokens {
		gone := false
		for _, each := range ended {
			gone = gone || token.same(each)
		}
		for _, each := range retried {
			if token.same(each) {
				token.DueAt, token.Tries, token.TriedSince = each.DueAt, each.Tries, each.TriedSince
				changed = true
			}
		}
		for _, each := range left {
			if token.same(each) {
				token.AccessToken, token.RevocationToken = "", ""
				token.LeftAt = now.UTC().Format(time.RFC3339)
				changed = true
			}
		}
		if at, errAt := time.Parse(time.RFC3339, token.LeftAt); token.LeftAt != "" &&
			(errAt != nil || now.Sub(at) >= devyreReplacedTokenLeftFor) {
			gone = true
		}
		if gone {
			changed = true
			continue
		}
		kept = append(kept, token)
	}
	if changed {
		l.tokens = kept
		l.saveLocked()
	}
}

// listed is what the credentials listing says of the ledger (`held_tokens`): each token by its
// credential's name, when it was made and its digest, when it was held and is due, the accounts it
// is held for, whether it was released, held for a removal here, held for an account this computer
// left (`forget`), or left; never a token.
func (l *devyreHeldLedger) listed() []gin.H {
	l.mu.Lock()
	defer l.mu.Unlock()
	listed := make([]gin.H, 0, len(l.tokens))
	for _, token := range l.tokens {
		entry := gin.H{"name": token.Name, "made_at": token.MadeAt, "held_at": token.HeldAt, "due_at": token.DueAt}
		if len(token.For) > 0 {
			entry["for"] = token.For
		}
		if token.AccessToken != "" {
			entry["digest"] = token.digest()
		}
		if token.Released {
			entry["released"] = true
		}
		if token.Removed {
			entry["removed"] = true
		}
		if token.Forget {
			entry["forget"] = true
		}
		if token.LeftAt != "" {
			entry["left_at"] = token.LeftAt
		}
		listed = append(listed, entry)
	}
	return listed
}

// saveLocked writes the ledger, or takes its file away while it holds nothing; whether it could.
func (l *devyreHeldLedger) saveLocked() bool {
	if l.path == "" || l.unreadable {
		return false
	}
	if len(l.tokens) == 0 {
		if err := os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Warnf("claude long-lived token: could not let go of the tokens held for the account's other computers: %v", err)
			return false
		}
		return true
	}
	if err := authseal.WriteJSON(l.path, l.tokens, ""); err != nil {
		log.Warnf("claude long-lived token: could not keep the tokens held for the account's other computers: %v", err)
		return false
	}
	return true
}

// devyreHeldOf is the ledger's entry for auth's long-lived token, held at now until the backstop,
// for the accounts its file was shared under and those given, with what its file says of it.
func devyreHeldOf(auth *coreauth.Auth, token *devyreLongLivedToken, madeAt string, removed bool, accounts []string, now time.Time) devyreHeldToken {
	held := devyreHeldToken{
		Name:            auth.ID,
		AccessToken:     token.accessToken,
		RevocationToken: token.revocationToken,
		MadeAt:          madeAt,
		Index:           token.index,
		ProxyURL:        token.proxyURL,
		HeldAt:          now.UTC().Format(time.RFC3339),
		DueAt:           now.Add(devyreReplacedHeldFor).UTC().Format(time.RFC3339),
		Removed:         removed,
		For:             coreauth.WithCarriedFor(coreauth.CarriedFor(auth), accounts...),
		CarriedIn:       coreauth.CarriedIn(auth),
		CarriedOut:      coreauth.CarriedOut(auth),
	}
	if expires, ok := auth.AccessTokenExpirationTime(); ok {
		held.Expire = expires.UTC().Format(time.RFC3339)
	}
	if ends, ok := coreauth.SignInEndsAt(auth); ok {
		held.EndsAt = tokenrefresh.FormatEnd(ends)
	}
	if scope, _ := auth.Metadata["scope"].(string); strings.TrimSpace(scope) != "" {
		held.Scope = strings.TrimSpace(scope)
	}
	return held
}

// devyreDueOf is the ledger's entry for a replaced token the file kept to end (unknown making, or
// never carried), released, due as it was, with the tries its end already got. One the file kept
// waiting for its replacement to serve (devyreReplacedToken.Waits) is held to the backstop instead,
// never released: another computer may serve with it.
func devyreDueOf(auth *coreauth.Auth, token devyreReplacedToken, now time.Time) devyreHeldToken {
	return devyreHeldToken{
		Name:            auth.ID,
		AccessToken:     token.AccessToken,
		RevocationToken: token.RevocationToken,
		MadeAt:          token.MadeAt,
		Index:           auth.SignInIndex(),
		ProxyURL:        auth.ProxyURL,
		HeldAt:          now.UTC().Format(time.RFC3339),
		DueAt:           token.DueAt,
		Released:        !token.Waits,
		For:             coreauth.CarriedFor(auth),
		Tries:           token.Tries,
		TriedSince:      token.TriedSince,
	}
}

// devyreUnansweredOf is the ledger's entry for a token a removal asked to end and got no answer
// for: released, asked again in devyreRetryWaits' first wait, and so on for devyreUnansweredFor,
// only then left and said so (the carry's third attack, decision 3: one timed-out request sent the
// person to claude.ai).
func devyreUnansweredOf(auth *coreauth.Auth, token *devyreLongLivedToken, now time.Time) devyreHeldToken {
	due, since, _ := devyreTryAgain(0, "", now)
	madeAt := ""
	if at, ok := coreauth.LongLivedMadeAt(auth); ok {
		madeAt = claude.SignedInAtText(at)
	}
	return devyreHeldToken{
		Name:            auth.ID,
		AccessToken:     token.accessToken,
		RevocationToken: token.revocationToken,
		MadeAt:          madeAt,
		Index:           token.index,
		ProxyURL:        token.proxyURL,
		HeldAt:          now.UTC().Format(time.RFC3339),
		DueAt:           due,
		Released:        true,
		Removed:         true,
		Tries:           1,
		TriedSince:      since,
	}
}

// devyreSettleHeld ends the tokens of the ledger due at now (the quota observer's tick, with
// devyreSettleReplacedTokens), each noted as ended, left, or due again where no answer came, and
// forgets each held for an account this computer left whose backstop passed: its old account's
// computers end it, never this one.
func (h *Handler) devyreSettleHeld(ctx context.Context, now time.Time) {
	if h == nil || h.cfg == nil {
		return
	}
	ledger := h.devyreHeld()
	ledger.settling.Lock()
	defer ledger.settling.Unlock()
	due, forgotten := ledger.due(now)
	if len(forgotten) > 0 {
		ledger.settled(forgotten, nil, nil, now)
		log.WithField("forgotten", len(forgotten)).
			Info("claude long-lived token: tokens held for an account this computer left were forgotten at their backstop, never ended")
	}
	h.devyreEndHeld(ctx, ledger, due, now)
}

// devyreEndHeld asks each of tokens to end, and notes in the ledger what came of each; the caller
// holds ledger.settling.
func (h *Handler) devyreEndHeld(ctx context.Context, ledger *devyreHeldLedger, tokens []devyreHeldToken, now time.Time) {
	var ended, left, retried []devyreHeldToken
	for _, token := range tokens {
		outcome := h.devyreEndLongLivedToken(ctx, &devyreLongLivedToken{
			index:           token.Index,
			account:         token.Name,
			proxyURL:        token.ProxyURL,
			accessToken:     token.AccessToken,
			revocationToken: token.RevocationToken,
		})
		log.WithFields(log.Fields{"auth_index": token.Index, "outcome": int(outcome), "released": token.Released}).
			Info("claude long-lived token: a token held for the account's other computers was asked to end")
		switch outcome {
		case claude.RevokeEnded:
			ended = append(ended, token)
			continue
		case claude.RevokeUnanswered:
			// No answer: asked again later, never let go for it (the carry's second attack).
			if dueAt, since, again := devyreTryAgain(token.Tries, token.TriedSince, now); again {
				token.DueAt, token.TriedSince, token.Tries = dueAt, since, token.Tries+1
				retried = append(retried, token)
				continue
			}
		}
		left = append(left, token)
	}
	ledger.settled(ended, left, retried, now)
}
