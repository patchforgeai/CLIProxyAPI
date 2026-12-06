package auth

// devyre: an account's own reads that the provider's API refuses hold its reads, never its requests
// (devyre/README.md, "A read the API refuses"; round 9 of Anvil's convenience audit, X-A1, and
// round 10, A/B's F3).
//
// An account's own reads (its usage, its usage resets, its model catalog, its profile: what a
// supervising app asks through the management api-call, the idle quota poller, and the router's
// own model lookups) carry its access token as a request does. Before round 9, only a request's
// 401 renewed a token (tryRefreshAfterUnauthorized): ChatGPT refused a Mac's ChatGPT account's
// token on every read from 2026-12-04 06:45 UTC on (its resets asked for 133 times and its catalog
// 16 by 11:14, all refused) while nothing renewed it. Round 9 renewed it on a read's 401 and, when
// the renewed token was refused too, held the whole credential as a request's 401 does: a read's
// refusal alone then kept every request off an account whose inference may still have worked, and
// each hold's end renewed its refresh token again, about 48 rotations a day, each a chance to lose
// an answer (round 10's F3).
//
// Now a read whose 401 met a token that has not run out renews it once (RenewForRead) and reads
// again, once a hold of reads (a renewal that failed in passing, with no answer from the token
// endpoint, spends nothing): no read renews it again before a read has worked (round 12 of
// Anvil's convenience audit, A/B's F4: one renewal in six hours spent a refresh token four times a
// day through a refusal that lasted days, the first renewal having shown a new token changes
// nothing), a mark kept in the token file (MetadataReadRenewedAt), as `api_refused_since` is, so a
// restart within a hold of reads spends no other single-use refresh token (round 13, A/B's F3:
// kept in memory, every restart through a refusal that lasted days renewed it again); a 401 on the
// renewed token too is the API refusing the account's reads
// (NoteReadRefused): its reads with that token are held, first for
// readHoldFirst, doubling with each refused read after a hold's end up to readHoldMax, a held read
// through api-call answered at once with the refusal and the poller passing it by (ReadHold). Its
// requests go on: only a request's own 401 holds the credential for requests (MarkResult), as it
// proves the refusal before routing skips the account, and only a request's refusal is listed
// (SignInListedStatusOf) and counted toward a refusal for hours. A read that works on the token, or
// another token in its place, ends the hold (NoteReadAnswered); a read's answer says nothing of a
// request's refusal either way. Only the token endpoint's own answer to a renewal ends the sign-in
// (devyre_refresh_outcome.go): a revoked ChatGPT sign-in meets its 401 there, and reads "Sign in
// again".
//
// A token that ran out says nothing by its 401: the refresh loop renews it on its schedule (after a
// wake or a start once the network answers, devyre_wake.go), and no read renews it ahead of that.
// Nor does an inference-only token's (a long-lived one, devyre_long_lived.go): a read may be outside
// its scope, and its requests alone judge it.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	log "github.com/sirupsen/logrus"
)

// maxReadAnswer bounds what is kept of a read's refusal: the API's message, never its whole body.
const maxReadAnswer = 200

// MetadataReadRenewedAt is the token file's key for when a read last renewed the credential's token,
// kept until a read works on one of its tokens (readRenewalSpent): the once-a-hold-of-reads mark,
// which a restart keeps (round 13 of Anvil's convenience audit, A/B's F3). Listed as
// `sign_in.read_renewed_at`, so a supervising app tells a read refusal that outlasted a renewal.
// A sign-in's own: never merged into the next one (IsAuthTokenPayloadKey).
const MetadataReadRenewedAt = "read_renewed_at"

// How long a refused read holds the account's reads: readHoldFirst after the first refusal of a
// token, doubled with each refused read after a hold's end, up to readHoldMax.
const (
	readHoldFirst = 2 * time.Minute
	readHoldMax   = time.Hour
)

// readRefusal is the provider's API refusing a credential's reads with the token they carried: its
// digest, since when, how many refused reads in a row, the API's answer and until when its reads are
// held. In memory: a restart reads afresh.
type readRefusal struct {
	token  string
	since  time.Time
	count  int
	answer string
	until  time.Time
}

// readAnswered is the last read that worked on one of the credential's tokens: its digest and when.
type readAnswered struct {
	token string
	at    time.Time
}

// ReadWorksAt reports when a read last worked on the token auth holds, where that was after the
// last request the API refused (a request's refusal, apiRefusals): the API takes the token again,
// whatever its requests last met. A supervising app that offers a sign-in for a token refused for
// hours withdraws it then (`sign_in.read_works_at`; Anvil's convenience audit, round 11, A1's rough
// edge): a sign-in gives another token of the same account, which changes nothing a token the API
// takes would, and the requests' hold ends at the next request that works, as before.
func ReadWorksAt(auth *Auth) (time.Time, bool) {
	if auth == nil {
		return time.Time{}, false
	}
	token := authAccessToken(auth)
	answered := auth.devyreReadAnswered
	if token == "" || answered.token == "" || answered.token != tokenDigest(token) {
		return time.Time{}, false
	}
	if refused := auth.devyreAPIRefused; refused.count > 0 && !answered.at.After(refused.at) {
		return time.Time{}, false
	}
	return answered.at, true
}

// ReadRefusedStatus reports whether a read's HTTP status is the provider's API refusing the access
// token it carried.
func ReadRefusedStatus(status int) bool {
	return status == http.StatusUnauthorized
}

// tokenLive reports whether auth's access token has not run out by what it says of its expiry;
// one that says nothing counts as live.
func tokenLive(auth *Auth, now time.Time) bool {
	expiry, ok := auth.ExpirationTime()
	return !ok || expiry.IsZero() || expiry.After(now)
}

// readRefusalHeld reports whether a request's refusal of auth's token holds it back as a whole until
// a next try that has not come yet, which renews it.
func readRefusalHeld(auth *Auth, now time.Time) bool {
	return auth.Unavailable && apiRefused(auth.LastError) && auth.NextRetryAfter.After(now)
}

// readRenewalSpent reports whether a read renewed auth's token already in this hold of reads: a
// read renewed it (ReadRenewedAt, kept in its file) and no read has worked on any of its tokens
// since (devyreReadAnswered in this run; one that worked clears the mark). A refusal that lasts
// days then renews it once, not four times a day, nor once more at every restart.
func readRenewalSpent(auth *Auth) bool {
	renewed, ok := ReadRenewedAt(auth)
	return ok && !auth.devyreReadAnswered.at.After(renewed)
}

// ReadRenewedAt reports when a read renewed auth's token in its hold of reads, as its token file
// keeps it (MetadataReadRenewedAt): from that renewal until a read works on one of its tokens,
// across restarts.
func ReadRenewedAt(auth *Auth) (time.Time, bool) {
	if auth == nil || auth.Metadata == nil {
		return time.Time{}, false
	}
	text, _ := auth.Metadata[MetadataReadRenewedAt].(string)
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(text))
	return at, err == nil && !at.IsZero()
}

// setReadRenewedAt keeps at as auth's read renewal mark (MetadataReadRenewedAt); the zero time
// clears it.
func setReadRenewedAt(auth *Auth, at time.Time) {
	if at.IsZero() {
		delete(auth.Metadata, MetadataReadRenewedAt)
		return
	}
	if auth.Metadata == nil {
		auth.Metadata = make(map[string]any)
	}
	auth.Metadata[MetadataReadRenewedAt] = at.UTC().Format(time.RFC3339Nano)
}

// readRenewalAnswered reports whether a renewal for a read that failed got the token endpoint's
// own answer (a grant error or another 4xx), which spends the hold's one renewal: one that never
// left, got no readable answer, a 5xx, a 429 or a page in place of the endpoint's answer failed
// in passing and spends nothing (round 12 of Anvil's convenience audit, the review of A/B's F4).
func readRenewalAnswered(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, tokenrefresh.ErrNotSent) {
		return false
	}
	switch refreshOutcomeOf(err).kind {
	case tokenrefresh.KindUnreachable, tokenrefresh.KindLost, tokenrefresh.KindRateLimited,
		tokenrefresh.KindServer, tokenrefresh.KindBlocked:
		return false
	}
	return true
}

// readRefusalCounts reports whether a read's 401 on sentToken says anything of auth's reads at now:
// the token is the one auth holds and has not run out, the router renews it (never an API key's, nor
// a long-lived token's), and its scope reaches its account's reads (never an inference-only token's:
// a read outside its scope says nothing of it, and its requests alone judge it).
func readRefusalCounts(auth *Auth, sentToken string, now time.Time) bool {
	if auth == nil || sentToken == "" || authAccessToken(auth) != sentToken {
		return false
	}
	return RenewsAccessToken(auth) && !InferenceOnly(auth) && tokenLive(auth, now)
}

// readsHeld reports whether auth's reads with token are held at now (NoteReadRefused), with the
// refusal that holds them.
func readsHeld(auth *Auth, token string, now time.Time) (readRefusal, bool) {
	if auth == nil || token == "" {
		return readRefusal{}, false
	}
	refused := auth.devyreReadRefused
	return refused, refused.token != "" && refused.token == tokenDigest(token) && now.Before(refused.until)
}

// ReadsHeld reports whether auth's own reads, with the token it holds, are held at now: the
// provider's API refused them and the hold has not ended. The idle quota poller passes it by, and
// so do the router's model lookups (cliproxy's devyreLookUp).
func ReadsHeld(auth *Auth, now time.Time) bool {
	_, held := readsHeld(auth, authAccessToken(auth), now)
	return held
}

// ReadsHeldUntil reports until when auth's own reads, with the token it holds, are held at now
// (ReadsHeld).
func ReadsHeldUntil(auth *Auth, now time.Time) (time.Time, bool) {
	refused, held := readsHeld(auth, authAccessToken(auth), now)
	if !held {
		return time.Time{}, false
	}
	return refused.until, true
}

// ReadsRefusedSince reports since when the provider's API has refused auth's own reads with the
// token it holds, held now or not: kept from the first refused read of that token until a read
// works on it, or the credential holds another token (NoteReadAnswered). The listing names it
// (`sign_in.reads_refused_since`), so a supervising app says how old an account's reading is once
// its reads have been refused for a while (Anvil's convenience audit, round 11, F5).
func ReadsRefusedSince(auth *Auth) (time.Time, bool) {
	if auth == nil {
		return time.Time{}, false
	}
	token := authAccessToken(auth)
	refused := auth.devyreReadRefused
	if token == "" || refused.token == "" || refused.token != tokenDigest(token) || refused.since.IsZero() {
		return time.Time{}, false
	}
	return refused.since, true
}

// ReadHold answers whether a read of credential id made with token is held now, until when, and the
// API's answer to the read that held it: an api-call made with it is answered so at once, with no
// upstream call.
func (m *Manager) ReadHold(id, token string) (time.Time, string, bool) {
	if m == nil || id == "" || token == "" {
		return time.Time{}, "", false
	}
	m.mu.RLock()
	refused, held := readsHeld(m.auths[id], token, time.Now())
	m.mu.RUnlock()
	if !held {
		return time.Time{}, "", false
	}
	return refused.until, refused.answer, true
}

// RenewForRead answers the credential a read the API refused (a 401 on the token of read, the
// credential as the read was made with it) is made again with: the one another renewal put in place
// meanwhile, or its token renewed now, once a hold of reads (readRenewalSpent). False where there
// is nothing to read again with: a long-lived token (nothing renews it), a sign-in that ended, a
// token that ran out (the refresh loop renews it), one a request's refusal holds already (its next
// try renews it), one a read renewed already with no read working since, or a renewal that failed
// (its outcome says what became of the sign-in). A request's own 401 renews it on its own path
// (tryRefreshAfterUnauthorized), whatever this says.
func (m *Manager) RenewForRead(ctx context.Context, read *Auth) (*Auth, bool) {
	if m == nil || read == nil || read.ID == "" {
		return nil, false
	}
	id, refusedToken := read.ID, authAccessToken(read)
	if refusedToken == "" {
		return nil, false
	}
	now := time.Now()
	m.mu.Lock()
	auth := m.auths[id]
	if auth == nil {
		m.mu.Unlock()
		return nil, false
	}
	if current := authAccessToken(auth); current != "" && current != refusedToken {
		renewed := auth.Clone()
		m.mu.Unlock()
		return renewed, true
	}
	if !readRefusalCounts(auth, refusedToken, now) || readRefusalHeld(auth, now) || readRenewalSpent(auth) {
		m.mu.Unlock()
		return nil, false
	}
	// Held while it is tried, so no other read renews it alongside; spent only once the token
	// endpoint answered (readRenewalAnswered), whatever it answered: one that failed in passing (no
	// answer, a 5xx, a 429) leaves this hold's renewal to the next refused read.
	before, _ := ReadRenewedAt(auth)
	setReadRenewedAt(auth, now)
	m.mu.Unlock()
	refreshed, err := m.refreshAuthForRequest(ctx, id, refusedToken)
	if err != nil && !readRenewalAnswered(err) {
		m.mu.Lock()
		if current := m.auths[id]; current != nil {
			if at, ok := ReadRenewedAt(current); ok && at.Equal(now) {
				setReadRenewedAt(current, before)
			}
		}
		m.mu.Unlock()
		return nil, false
	}
	m.keepReadRenewal(ctx, id, now)
	if err != nil || refreshed == nil || authAccessToken(refreshed) == refusedToken {
		return nil, false
	}
	log.WithFields(signInLogFields(refreshed)).
		Infof("%s: the API refused its token on a read; renewed it to read again", signInName(refreshed))
	return refreshed, true
}

// keepReadRenewal writes the hold's spent renewal (at) into the credential's token file, so a
// restart before a read works renews nothing more (readRenewalSpent): once a hold of reads, a
// write of its own, whatever the refresh's save kept of it.
func (m *Manager) keepReadRenewal(ctx context.Context, id string, at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.auths[id]
	if current == nil {
		return
	}
	if kept, ok := ReadRenewedAt(current); ok && kept.After(at) {
		return
	}
	setReadRenewedAt(current, at)
	current.Generation++
	current.UpdatedAt = time.Now()
	_ = m.persist(ctx, current)
}

// NoteReadRefused takes a read's 401 on the token of read (answer: the API's message, safe for a
// log) as the API refusing the credential's reads with it: they are held, readHoldFirst after the
// first, doubled with each refused read after a hold's end, up to readHoldMax. Its requests go on,
// and nothing is listed of it: a request proves a refusal (MarkResult). Nothing for a token the
// credential no longer holds, one that ran out, or a read refused while its reads are held already.
func (m *Manager) NoteReadRefused(_ context.Context, read *Auth, answer string) {
	if m == nil || read == nil || read.ID == "" {
		return
	}
	id, sentToken := read.ID, authAccessToken(read)
	now := time.Now()
	message := tokenrefresh.Cut(strings.TrimSpace(answer), maxReadAnswer)
	if message == "" {
		message = "unauthorized"
	}
	m.mu.Lock()
	auth := m.auths[id]
	if !readRefusalCounts(auth, sentToken, now) {
		m.mu.Unlock()
		return
	}
	if _, held := readsHeld(auth, sentToken, now); held {
		m.mu.Unlock()
		return
	}
	digest := tokenDigest(sentToken)
	refused := auth.devyreReadRefused
	if refused.token != digest {
		refused = readRefusal{token: digest, since: now}
	}
	refused.count++
	refused.answer = message
	hold := readHoldFirst
	for i := 1; i < refused.count && hold < readHoldMax; i++ {
		hold *= 2
	}
	refused.until = now.Add(min(hold, readHoldMax))
	auth.devyreReadRefused = refused
	fields := signInLogFields(auth)
	name := signInName(auth)
	m.mu.Unlock()
	fields["step"] = "read"
	fields["answer"] = message
	fields["reads_held_until"] = refused.until.UTC().Format(time.RFC3339)
	entry := log.WithFields(fields)
	if refused.count == 1 {
		entry.Infof("%s: the API refused its token on a read (%s); its reads wait, its requests go on", name, message)
		return
	}
	entry.Debugf("%s: the API refused its token on a read again (%s)", name, message)
}

// NoteReadAnswered takes a read that worked on the token of read, the token the credential holds,
// as proof that the API takes it for reads: a hold a refused read put on its reads ends. A request's
// refusal stays as it is: a request proves its own (MarkResult). Nothing for a token it no longer
// holds.
func (m *Manager) NoteReadAnswered(ctx context.Context, read *Auth) {
	if m == nil || read == nil || read.ID == "" {
		return
	}
	id, sentToken := read.ID, authAccessToken(read)
	if sentToken == "" {
		return
	}
	now := time.Now()
	m.mu.Lock()
	auth := m.auths[id]
	if auth == nil || authAccessToken(auth) != sentToken {
		m.mu.Unlock()
		return
	}
	auth.devyreReadAnswered = readAnswered{token: tokenDigest(sentToken), at: now}
	// The hold of reads is over: the next refused read may renew the token once more, after a
	// restart too.
	if _, renewed := ReadRenewedAt(auth); renewed {
		setReadRenewedAt(auth, time.Time{})
		auth.Generation++
		auth.UpdatedAt = now
		_ = m.persist(ctx, auth)
	}
	if auth.devyreReadRefused.token == "" {
		m.mu.Unlock()
		return
	}
	refused := auth.devyreReadRefused
	auth.devyreReadRefused = readRefusal{}
	fields := signInLogFields(auth)
	name := signInName(auth)
	m.mu.Unlock()
	if refused.token != tokenDigest(sentToken) {
		return
	}
	fields["step"] = "read"
	fields["for"] = now.Sub(refused.since).Round(time.Second).String()
	log.WithFields(fields).Infof("%s: the API takes its token on reads again", name)
}
