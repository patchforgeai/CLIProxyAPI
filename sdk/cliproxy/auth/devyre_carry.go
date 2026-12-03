package auth

// devyre: a long-lived Claude token carried from the computer that signed it in to the account's
// other computers (devyre/README.md, "A long-lived token on every computer"). The supervising app
// passes the token between its computers end to end and hands it to each router, which keeps it as
// its own sign-in's file keeps one (management devyre_carry.go). The same token then serves on every
// computer of the account, so what one router learns of it is the token's on every one: a token
// the API ended, and Claude's refusal of its account until its owner accepts the updated terms.
// The app tells each router what another found (DevyreEndCarried, DevyreHoldTermsFrom), by the
// token's own name among the computers: when it was made (LongLivedMadeAt), the same wherever it
// was carried, never the token or a digest of it.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	log "github.com/sirupsen/logrus"
)

const (
	// MetadataSignedInAt is the token file's key for when its sign-in was made (RFC 3339): a
	// long-lived token's name among the computers that hold it, kept as the maker had it wherever
	// the token is carried. A sign-in's own: never merged into the next one.
	MetadataSignedInAt = "signed_in_at"
	// MetadataCarriedIn marks a token file that another computer's sign-in made and the supervising
	// app carried here: one the person never signed in on this computer, which a computer leaving
	// the account lets go of. A sign-in's own: a sign-in here makes the file its own again.
	MetadataCarriedIn = "carried_in"
	// MetadataCarriedOut marks a token file whose long-lived token this router gave to another
	// computer of the account (management DevyreCarryOut): one that may serve there, held for it
	// once a newer one replaces it here. A sign-in's own, as MetadataCarriedIn is.
	MetadataCarriedOut = "carried_out"
	// MetadataCarriedFor lists the cloud accounts (the supervising app's, never Claude's) under
	// which the file's long-lived token was carried here or given out: the account whose computers
	// may serve with it, for which it is held once a newer one replaces it here or it is removed
	// here (management devyre_held_tokens.go, `for`). A sign-in's own, as MetadataCarriedIn is.
	MetadataCarriedFor = "carried_for"
)

// ErrNotCarriedToken is a carried token's word about a credential that holds another token than
// the one named (another sign-in replaced it, or it was never carried here).
var ErrNotCarriedToken = errors.New("the credential holds another token")

// LongLivedMadeAt is when auth's long-lived token was made: its sign-in's time as its file keeps
// it (MetadataSignedInAt), else, for a file from before that key, its last refresh, which nothing
// moves for a token nothing refreshes. False for any other credential, or one whose file says
// neither.
func LongLivedMadeAt(auth *Auth) (time.Time, bool) {
	if !LongLived(auth) {
		return time.Time{}, false
	}
	for _, key := range []string{MetadataSignedInAt, "last_refresh"} {
		text := authMetadataString(auth, key)
		if text == "" {
			continue
		}
		if at, errParse := time.Parse(time.RFC3339Nano, text); errParse == nil {
			return at, true
		}
	}
	return time.Time{}, false
}

// CarriedIn reports whether auth's token file was carried here from another computer
// (MetadataCarriedIn): never signed in on this one.
func CarriedIn(auth *Auth) bool {
	if auth == nil || auth.Metadata == nil {
		return false
	}
	carried, _ := auth.Metadata[MetadataCarriedIn].(bool)
	return carried
}

// CarriedOut reports whether auth's long-lived token was given to another computer of the account
// (MetadataCarriedOut).
func CarriedOut(auth *Auth) bool {
	if auth == nil || auth.Metadata == nil {
		return false
	}
	given, _ := auth.Metadata[MetadataCarriedOut].(bool)
	return given
}

// CarriedFor is the cloud accounts auth's long-lived token was carried or given under
// (MetadataCarriedFor), in the order first said; none for a token never shared.
func CarriedFor(auth *Auth) []string {
	if auth == nil || auth.Metadata == nil {
		return nil
	}
	var accounts []string
	switch listed := auth.Metadata[MetadataCarriedFor].(type) {
	case []string:
		accounts = append(accounts, listed...)
	case []any:
		for _, each := range listed {
			if text, ok := each.(string); ok {
				accounts = append(accounts, text)
			}
		}
	}
	return WithCarriedFor(nil, accounts...)
}

// WithCarriedFor is accounts with each of more that it lacks, blank ones left out.
func WithCarriedFor(accounts []string, more ...string) []string {
	out := append([]string(nil), accounts...)
	for _, account := range more {
		account = strings.TrimSpace(account)
		if account == "" || slices.Contains(out, account) {
			continue
		}
		out = append(out, account)
	}
	return out
}

// SharedLongLived reports whether auth's long-lived token may serve on another computer of the
// account: carried here, or given out from here. Only such a token is held for the others once a
// newer one replaces it, or its account is removed here alone; any other is ended as before.
func SharedLongLived(auth *Auth) bool {
	return LongLived(auth) && (CarriedIn(auth) || CarriedOut(auth))
}

// CarriedTokenDigest is how the computers tell two long-lived tokens made at the same time apart
// (to the millisecond, or to the second for a file from before MetadataSignedInAt): 16 hex of the
// token's SHA-256 (TokenDigest), which says nothing of the token itself. Empty for no token.
func CarriedTokenDigest(token string) string {
	digest := TokenDigest(strings.TrimSpace(token))
	if len(digest) > 16 {
		return digest[:16]
	}
	return digest
}

// CarriedTokenNewer reports whether a token made at a, of digest aDigest, wins over one made at b,
// of digest bDigest, on every computer of the account: the later made, and of two made at the same
// time, the greater digest. Never true of one token and itself.
func CarriedTokenNewer(a time.Time, aDigest string, b time.Time, bDigest string) bool {
	if !SameMadeAt(a, b) {
		return a.After(b)
	}
	return aDigest > bDigest
}

// LongLivedServedAt is when a request on auth's token last worked in this run, zero for none since
// the router started or the token changed: a replaced token is released for the account's other
// computers only once the token that replaced it served here (management devyre_auth_files.go
// `served_at`).
func LongLivedServedAt(auth *Auth) time.Time {
	if auth == nil {
		return time.Time{}
	}
	return auth.devyreLongLived.worked
}

// SameMadeAt reports whether two times name the same token: equal to the millisecond, as RFC 3339
// keeps them on every computer.
func SameMadeAt(a, b time.Time) bool {
	return a.Truncate(time.Millisecond).Equal(b.Truncate(time.Millisecond))
}

// LongLivedEndedWords reports whether an answer's words say a long-lived token ended for good
// (longLivedRefusals: revoked, or expired), and as what kind of end.
func LongLivedEndedWords(message string) (tokenrefresh.Kind, bool) {
	words := strings.ToLower(message)
	for _, refusal := range longLivedRefusals {
		if strings.Contains(words, refusal.words) {
			return refusal.kind, true
		}
	}
	return "", false
}

// carriedCredential is the credential id names under the manager's lock, if it holds the long-lived
// token made at madeAt; ErrNotCarriedToken where it holds another, nil and no error where none.
func (m *Manager) carriedCredential(id string, madeAt time.Time) (*Auth, error) {
	auth := m.auths[id]
	if auth == nil {
		return nil, nil
	}
	held, ok := LongLivedMadeAt(auth)
	if !ok || !SameMadeAt(held, madeAt) {
		return nil, ErrNotCarriedToken
	}
	return auth, nil
}

// DevyreEndCarried ends the sign-in of the credential id, a long-lived token made at madeAt, which
// the API ended on another computer that holds the same token (revoked on claude.ai, or past its
// end there): its file keeps it ended as one ended here would, and nothing sends it again, so no
// computer keeps trying a token another found ended. It reports whether it ended it now (false: it
// was ended already); ErrNotCarriedToken where the credential holds another token.
func (m *Manager) DevyreEndCarried(ctx context.Context, id string, madeAt time.Time, kind tokenrefresh.Kind, answer string, now time.Time) (bool, error) {
	if m == nil {
		return false, nil
	}
	if !kind.Terminal() {
		kind = tokenrefresh.KindRevoked
	}
	m.mu.Lock()
	auth, errHeld := m.carriedCredential(id, madeAt)
	if errHeld != nil || auth == nil {
		m.mu.Unlock()
		return false, errHeld
	}
	if hasEndedSignIn(auth) {
		m.mu.Unlock()
		return false, nil
	}
	before := SignInListedStatusOf(auth, now)
	words := strings.TrimSpace(answer)
	if words == "" {
		words = "ended on another computer"
	}
	markSignInEnded(auth, refreshOutcome{kind: kind, answer: words}, now)
	auth.devyreAPIRefused = apiRefusals{}
	// Held as a request's 401 that ended it holds it (hasUnauthorizedAuthFailure): nothing routes
	// to it until it is signed in again.
	auth.Unavailable = true
	auth.Status = StatusError
	auth.StatusMessage = signInEndedMessage(kind)
	auth.LastError = &Error{Code: "unauthorized", Message: words, HTTPStatus: http.StatusUnauthorized}
	auth.NextRetryAfter = time.Time{}
	auth.NextRefreshAfter = time.Time{}
	auth.Generation++
	auth.UpdatedAt = now
	_ = m.persist(ctx, auth)
	snapshot := auth.Clone()
	m.mu.Unlock()
	logSignInChange(snapshot, "request", before, SignInStatusOf(snapshot))
	log.WithFields(signInLogFields(snapshot)).WithField("reason", string(kind)).
		Infof("%s: its long-lived token ended on another computer of the account; ended here too", signInName(snapshot))
	if m.scheduler != nil {
		m.scheduler.upsertAuth(snapshot)
	}
	return true, nil
}

// DevyreHoldTermsFrom holds the credential id, a long-lived token made at madeAt, for its account's
// terms as another computer holding the same token found them refused since since: as a refusal
// here would hold it (devyreAfterResult), its try armed at the hold's end, unless a request on it
// worked here since then (the terms were accepted). It reports whether it holds it now;
// ErrNotCarriedToken where the credential holds another token.
func (m *Manager) DevyreHoldTermsFrom(ctx context.Context, id string, madeAt, since, now time.Time) (bool, error) {
	if m == nil {
		return false, nil
	}
	m.mu.Lock()
	auth, errHeld := m.carriedCredential(id, madeAt)
	if errHeld != nil || auth == nil {
		m.mu.Unlock()
		return false, errHeld
	}
	if !auth.devyreLongLived.termsSince.IsZero() {
		m.mu.Unlock()
		return true, nil
	}
	if auth.Disabled || auth.Status == StatusDisabled || hasEndedSignIn(auth) ||
		auth.devyreLongLived.worked.After(since) {
		m.mu.Unlock()
		return false, nil
	}
	refusal := Result{
		AuthID:   id,
		Provider: auth.Provider,
		SentWith: TokenDigest(authAccessToken(auth)),
		// In the words a terms refusal is read by (ClaudeTermsRefusal).
		Error: &Error{
			Message:    "We've updated our Consumer Terms: refused on another computer until they are accepted",
			HTTPStatus: http.StatusBadRequest,
		},
	}
	if !devyreAfterResult(auth, refusal, nil, now) {
		m.mu.Unlock()
		return false, nil
	}
	if since.Before(now) {
		auth.devyreLongLived.termsSince = since
	}
	m.devyreArmTermsTry(auth.ID, auth.devyreLongLived.termsNextTry)
	auth.Generation++
	auth.UpdatedAt = now
	_ = m.persist(ctx, auth)
	snapshot := auth.Clone()
	m.mu.Unlock()
	log.WithFields(signInLogFields(snapshot)).
		Infof("%s: another computer holding its token found its account's terms refused; held here too", signInName(snapshot))
	if m.scheduler != nil {
		m.scheduler.upsertAuth(snapshot)
	}
	return true, nil
}
