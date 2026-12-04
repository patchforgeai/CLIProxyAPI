package auth

// devyre: an account's own reads meet its token's refusal as a request does (devyre/README.md, "A
// read the API refuses"; round 9 of Anvil's convenience audit, X-A1).
//
// An account's own reads (its usage, its usage resets, its model catalog, its profile: what a
// supervising app asks through the management api-call, and the router's own model lookups) carry
// its access token as a request does. Before, only a request's 401 renewed a token
// (tryRefreshAfterUnauthorized) or held the credential (MarkResult): ChatGPT refused a Mac's ChatGPT
// account's token on every read from 2026-12-04 06:45 UTC on (its resets asked for 133 times and
// its catalog 16 by 11:14, both refused) while the credential was listed as fine, nothing renewed
// it, and the person would have learned of it only when a turn met the 401. Now a read whose 401
// met a token that has not run out renews it once (RenewForRead) and reads again; a 401 on the
// renewed token too is the API refusing it, taken as a request's 401 is (NoteReadRefused:
// held, listed retrying `unauthorized`, then refusing once it keeps refusing a just-refreshed
// token at two tries), and a read that works on the token the credential holds clears that
// (NoteReadAnswered), as a request that works does. Only the token endpoint's own answer to the
// renewal ends the sign-in (devyre_refresh_outcome.go): a revoked ChatGPT sign-in meets its 401
// there, and reads "Sign in again".
//
// A token that ran out says nothing by its 401: the refresh loop renews it on its schedule (after a
// wake or a start once the network answers, devyre_wake.go), and no read renews it ahead of that.
// Nor does an inference-only token's (a long-lived one, devyre_long_lived.go): a read may be outside
// its scope, and its requests alone judge it.
// While a refusal holds the credential, a read's 401 on the same token changes nothing: its next
// try renews it, as for a request.

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	log "github.com/sirupsen/logrus"
)

// maxReadAnswer bounds what is kept of a read's refusal: the API's message, never its whole body.
const maxReadAnswer = 200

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

// readRefusalHeld reports whether the API's refusal of auth's token holds it back as a whole until
// a next try that has not come yet.
func readRefusalHeld(auth *Auth, now time.Time) bool {
	return auth.Unavailable && apiRefused(auth.LastError) && auth.NextRetryAfter.After(now)
}

// readRefusalCounts reports whether a read's 401 on sentToken says anything of auth's sign-in at
// now: the token is the one auth holds and has not run out, the router renews it (never an API
// key's, nor a long-lived token's), its scope reaches its account's reads (never an inference-only
// token's: a read outside its scope says nothing of it, and its requests alone judge it), and no
// refusal of it holds the credential already.
func readRefusalCounts(auth *Auth, sentToken string, now time.Time) bool {
	if auth == nil || sentToken == "" || authAccessToken(auth) != sentToken {
		return false
	}
	return RenewsAccessToken(auth) && !InferenceOnly(auth) && tokenLive(auth, now) && !readRefusalHeld(auth, now)
}

// RenewForRead answers the credential a read the API refused (a 401 on the token of read, the
// credential as the read was made with it) is made again with: the one another renewal put in place
// meanwhile, or its token renewed now, once. False where there is nothing to read again with: a
// long-lived token (nothing renews it), a sign-in that ended, a token that ran out (the refresh loop
// renews it), one a refusal holds already (its next try renews it), or a renewal that failed (its
// outcome says what became of the sign-in).
func (m *Manager) RenewForRead(ctx context.Context, read *Auth) (*Auth, bool) {
	if m == nil || read == nil || read.ID == "" {
		return nil, false
	}
	id, refusedToken := read.ID, authAccessToken(read)
	if refusedToken == "" {
		return nil, false
	}
	m.mu.RLock()
	auth := m.auths[id].Clone()
	m.mu.RUnlock()
	if auth == nil {
		return nil, false
	}
	if current := authAccessToken(auth); current != "" && current != refusedToken {
		return auth, true
	}
	if !readRefusalCounts(auth, refusedToken, time.Now()) {
		return nil, false
	}
	refreshed, err := m.refreshAuthForRequest(ctx, id, refusedToken)
	if err != nil || refreshed == nil || authAccessToken(refreshed) == refusedToken {
		return nil, false
	}
	log.WithFields(signInLogFields(refreshed)).
		Infof("%s: the API refused its token on a read; renewed it to read again", signInName(refreshed))
	return refreshed, true
}

// NoteReadRefused takes a read's 401 on the token of read (answer: the API's message, safe for a
// log) as the API refusing the credential's access token, as a request's 401 is (MarkResult): the
// credential is held until its next try, which renews it, and listed retrying `unauthorized`;
// refusing once the API refused a just-refreshed token at two tries in a row. Nothing for a token
// the credential no longer holds, one that ran out, or one a refusal holds already.
func (m *Manager) NoteReadRefused(ctx context.Context, read *Auth, answer string) {
	if m == nil || read == nil || read.ID == "" {
		return
	}
	id, sentToken := read.ID, authAccessToken(read)
	now := time.Now()
	m.mu.RLock()
	auth := m.auths[id]
	counts := readRefusalCounts(auth, sentToken, now)
	var provider string
	var before SignInStatus
	if counts {
		provider = auth.Provider
		before = SignInListedStatusOf(auth, now)
	}
	m.mu.RUnlock()
	if !counts {
		return
	}
	message := tokenrefresh.Cut(strings.TrimSpace(answer), maxReadAnswer)
	if message == "" {
		message = "unauthorized"
	}
	m.MarkResult(ctx, Result{
		AuthID:               id,
		Provider:             provider,
		Success:              false,
		SkipQuotaObservation: true,
		SentWith:             tokenDigest(sentToken),
		Error:                &Error{Code: "unauthorized", Message: message, HTTPStatus: http.StatusUnauthorized},
	})
	m.mu.RLock()
	after := m.auths[id].Clone()
	m.mu.RUnlock()
	if after == nil {
		return
	}
	status := SignInListedStatusOf(after, time.Now())
	if status.State == before.State && status.Reason == before.Reason {
		return
	}
	fields := signInLogFields(after)
	fields["step"] = "read"
	fields["to"] = signInStateWord(status.State)
	fields["answer"] = message
	if !status.NextTryAt.IsZero() {
		fields["next_try"] = status.NextTryAt.UTC().Format(time.RFC3339)
	}
	log.WithFields(fields).Infof("sign-in of %s %s: the API refused its token on a read (%s)", signInName(after), signInStateWord(status.State), message)
}

// NoteReadAnswered takes a read that worked on the token of read, the token the credential holds,
// as proof that the API takes it: a refusal the router counted of it is cleared, and a hold its
// refusal put on the credential as a whole lifted, as a request that works does (MarkResult),
// without touching anything else that holds it back (a limit's hold stays). Nothing for a token it
// no longer holds.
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
	_, keptSince := APIRefusedSince(auth)
	held := auth.Unavailable && apiRefused(auth.LastError) && !hasUnauthorizedAuthFailure(auth)
	if auth.devyreAPIRefused.count == 0 && !keptSince && !held {
		m.mu.Unlock()
		return
	}
	before := SignInListedStatusOf(auth, now)
	auth.devyreAPIRefused = apiRefusals{}
	delete(auth.Metadata, MetadataAPIRefusedSince)
	if held {
		auth.Unavailable = false
		auth.NextRetryAfter = time.Time{}
		auth.LastError = nil
		auth.StatusMessage = ""
		auth.Status = StatusActive
		_ = clearUnauthorizedModelStates(auth, now)
		updateAggregatedAvailability(auth, now)
	}
	auth.Generation++
	auth.UpdatedAt = now
	_ = m.persist(ctx, auth)
	snapshot := auth.Clone()
	m.mu.Unlock()
	// Both selection paths see the same generation (as a hold usage recovery lifted is published).
	models, epoch := registry.GetGlobalRegistry().GetModelsAndEpochForClient(id)
	projections := make([]registry.ClientModelProjection, 0, len(models))
	for _, model := range models {
		if model != nil && model.ID != "" {
			projections = append(projections, m.clientModelProjectionForAuth(snapshot, model.ID, now))
		}
	}
	registry.GetGlobalRegistry().ApplyClientModelProjections(id, epoch, snapshot.Generation, projections)
	if m.scheduler != nil {
		m.scheduler.upsertAuth(snapshot)
	}
	if before.State != SignInFine {
		fields := signInLogFields(snapshot)
		fields["step"] = "read"
		fields["from"] = signInStateWord(before.State)
		if !before.Since.IsZero() {
			fields["for"] = now.Sub(before.Since).Round(time.Second).String()
		}
		log.WithFields(fields).Infof("sign-in of %s: the API takes its token again, as a read on it worked", signInName(snapshot))
	}
}
