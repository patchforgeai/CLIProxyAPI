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
// one, the token that replaced it served here), or the backstop, devyreReplacedHeldFor after it
// was held, never in the first devyreHeldStartGrace of a run (the app says what it knows first).
// While another computer of the account serves with one, or it is held for an account this
// computer left, the app says so (`renew`), and its backstop is put off by as long. A released
// token is ended once due (a replaced one ten minutes after it was replaced, so requests sent with
// it here finish first) at the quota observer's tick; one whose end got no answer is asked again
// after a wait that grows (devyreTryAgain), and one whose end an answer did not prove, or that got
// none for devyreUnansweredFor, is listed as left for devyreReplacedTokenLeftFor, its token let go
// of, so the app tells the person where to end it. Never a token in a log line: each is named by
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
	// Tries is how many times its end got no answer, since TriedSince (devyreTryAgain).
	Tries      int    `json:"tries,omitempty"`
	TriedSince string `json:"tried_since,omitempty"`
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

// devyreHeldLedger is the ledger of one router, read from its auth folder once.
type devyreHeldLedger struct {
	mu     sync.Mutex
	loaded bool
	// unreadable: the file is there and could not be read (another key sealed it, or it is
	// damaged): nothing is written over it, and nothing is held in it.
	unreadable bool
	path       string
	tokens     []devyreHeldToken
}

// devyreHeld is the handler's ledger, read from its auth folder at first use.
func (h *Handler) devyreHeld() *devyreHeldLedger {
	l := &h.devyreState().held
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.loaded {
		l.loaded = true
		if h.cfg != nil && h.cfg.AuthDir != "" {
			l.path = filepath.Join(h.cfg.AuthDir, devyreHeldTokensFile)
			data, err := authseal.ReadFile(l.path)
			switch {
			case err == nil:
				if errJSON := json.Unmarshal(data, &l.tokens); errJSON != nil {
					l.unreadable = true
					log.Warnf("claude long-lived token: the tokens held for the account's other computers could not be read: %v", errJSON)
				}
			case !errors.Is(err, os.ErrNotExist):
				l.unreadable = true
				log.Warnf("claude long-lived token: the tokens held for the account's other computers could not be read: %v", err)
			}
		}
	}
	return l
}

// hold keeps tokens, and reports whether it could: false where the ledger cannot be read or
// written, or there is no auth folder to keep it in.
func (l *devyreHeldLedger) hold(tokens ...devyreHeldToken) bool {
	if len(tokens) == 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.unreadable || l.path == "" {
		return false
	}
	before := l.tokens
	l.tokens = append(append([]devyreHeldToken(nil), l.tokens...), tokens...)
	if !l.saveLocked() {
		l.tokens = before
		return false
	}
	return true
}

// release lets go of the held tokens of credential name made at madeAt (of digest, where given):
// each is due at its grace's end from when it was held, a removal's at once; or, renew, each is
// held devyreReplacedHeldFor from now (another computer serves with it). How many it released or
// renewed; an error where that could not be kept.
func (l *devyreHeldLedger) release(name string, madeAt time.Time, digest string, renew bool, now time.Time) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	released := 0
	before := append([]devyreHeldToken(nil), l.tokens...)
	for i := range l.tokens {
		token := &l.tokens[i]
		if token.Released || token.LeftAt != "" || !token.names(name, madeAt, digest) {
			continue
		}
		released++
		if renew {
			token.DueAt = now.Add(devyreReplacedHeldFor).UTC().Format(time.RFC3339)
			continue
		}
		due := now
		if held, errHeld := time.Parse(time.RFC3339, token.HeldAt); errHeld == nil && !token.Removed &&
			held.Add(devyreReplacedTokenGrace).After(now) {
			due = held.Add(devyreReplacedTokenGrace)
		}
		token.Released = true
		token.DueAt = due.UTC().Format(time.RFC3339)
	}
	if released > 0 && !l.saveLocked() {
		l.tokens = before
		return 0, errors.New("the release could not be kept")
	}
	return released, nil
}

// due is every token to end at now: released and past its grace, or held past the backstop once
// the router ran devyreHeldStartGrace.
func (l *devyreHeldLedger) due(now time.Time) []devyreHeldToken {
	l.mu.Lock()
	defer l.mu.Unlock()
	var due []devyreHeldToken
	for _, token := range l.tokens {
		if token.LeftAt != "" || (!token.Released && now.Sub(devyreRouterStarted) < devyreHeldStartGrace) {
			continue
		}
		if at, errAt := time.Parse(time.RFC3339, token.DueAt); errAt != nil || !at.After(now) {
			due = append(due, token)
		}
	}
	return due
}

// settled takes what ending the tokens due said: each ended goes, each left is kept as left
// (its token let go of), each retried is due again as it says, and left ones past
// devyreReplacedTokenLeftFor go.
func (l *devyreHeldLedger) settled(ended, left, retried []devyreHeldToken, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	same := func(a, b devyreHeldToken) bool {
		return a.Name == b.Name && a.MadeAt == b.MadeAt && a.AccessToken == b.AccessToken
	}
	changed := false
	kept := l.tokens[:0:0]
	for _, token := range l.tokens {
		gone := false
		for _, each := range ended {
			gone = gone || same(token, each)
		}
		for _, each := range retried {
			if same(token, each) {
				token.DueAt, token.Tries, token.TriedSince = each.DueAt, each.Tries, each.TriedSince
				changed = true
			}
		}
		for _, each := range left {
			if same(token, each) {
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
// is held for, whether it was released, held for a removal here, or left; never a token.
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
// for the accounts its file was shared under and those given.
func devyreHeldOf(auth *coreauth.Auth, token *devyreLongLivedToken, madeAt string, removed bool, accounts []string, now time.Time) devyreHeldToken {
	return devyreHeldToken{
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
	}
}

// devyreDueOf is the ledger's entry for a replaced token the file kept to end (unknown making, or
// never carried), released, due as it was, with the tries its end already got.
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
		Released:        true,
		Tries:           token.Tries,
		TriedSince:      token.TriedSince,
	}
}

// devyreSettleHeld ends the tokens of the ledger due at now (the quota observer's tick, with
// devyreSettleReplacedTokens), each noted as ended, left, or due again where no answer came.
func (h *Handler) devyreSettleHeld(ctx context.Context, now time.Time) {
	if h == nil || h.cfg == nil {
		return
	}
	ledger := h.devyreHeld()
	due := ledger.due(now)
	var ended, left, retried []devyreHeldToken
	for _, token := range due {
		outcome := h.devyreEndLongLivedToken(ctx, &devyreLongLivedToken{
			index:           token.Index,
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
