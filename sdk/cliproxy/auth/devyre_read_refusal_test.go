package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
)

// devyre: an account's own reads the API refuses renew its token once and hold its reads, never its
// requests (devyre_read_refusal.go; round 9 of Anvil's convenience audit, X-A1: ChatGPT refused a
// Mac's ChatGPT account's token on every read for hours while nothing renewed it; round 10, A/B's
// F3: holding the whole credential on a read's 401 kept requests off it).

// devyreReadFixture is a ChatGPT credential whose token the API refuses ("stale-access-token"),
// with an executor whose renewals hand out the tokens of renewals in turn.
func devyreReadFixture(t *testing.T, renewals ...string) (*Manager, *unauthorizedRefreshExecutor, *Auth) {
	t.Helper()
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	auth := &Auth{
		ID:       "chatgpt-read",
		Provider: "codex",
		Metadata: map[string]any{
			"access_token":  "stale-access-token",
			"refresh_token": "read-refresh-token",
			"expired":       time.Now().Add(6 * 24 * time.Hour).UTC().Format(time.RFC3339),
		},
	}
	executor := &unauthorizedRefreshExecutor{id: "codex", refreshTokens: map[string]string{}}
	next := 0
	if len(renewals) > 0 {
		executor.refreshTokens[auth.ID] = renewals[0]
	}
	executor.onRefresh = func() {
		next++
		if next < len(renewals) {
			executor.refreshTokens[auth.ID] = renewals[next]
		}
	}
	m := NewManager(nil, nil, nil)
	m.RegisterExecutor(executor)
	if _, err := m.Register(context.Background(), auth); err != nil {
		t.Fatalf("register: %v", err)
	}
	held, _ := m.GetByID(auth.ID)
	return m, executor, held
}

const invalidated = "Your authentication token has been invalidated. Please try signing in again."

// A read refused on a live token renews it once, and the read made again with the renewed token
// that works leaves the sign-in fine.
func TestDevyreAReadTheAPIRefusedRenewsTheTokenOnceAndReadsAgain(t *testing.T) {
	m, executor, read := devyreReadFixture(t, "fresh-access-token")
	renewed, ok := m.RenewForRead(context.Background(), read)
	if !ok || authAccessToken(renewed) != "fresh-access-token" || executor.RefreshCalls() != 1 {
		t.Fatalf("renewed %v with %q after %d refreshes, want the fresh token after one", ok, authAccessToken(renewed), executor.RefreshCalls())
	}
	// Another read refused on the old token meanwhile reads again with the renewed one, renewing nothing.
	again, ok := m.RenewForRead(context.Background(), read)
	if !ok || authAccessToken(again) != "fresh-access-token" || executor.RefreshCalls() != 1 {
		t.Fatalf("a second read of the old token: %v %q after %d refreshes", ok, authAccessToken(again), executor.RefreshCalls())
	}
	// Its 401 says nothing now: the credential holds another token.
	m.NoteReadRefused(context.Background(), read, invalidated)
	m.NoteReadAnswered(context.Background(), renewed)
	current, _ := m.GetByID(read.ID)
	if status := SignInListedStatusOf(current, time.Now()); status.State != SignInFine || current.Unavailable {
		t.Fatalf("listed %+v (unavailable %v), want fine", status, current.Unavailable)
	}
}

// A renewed token the API refuses too holds the account's reads, never its requests (round 10 of
// Anvil's convenience audit, A/B's F3: round 9 held the whole credential on a read's 401, keeping
// requests off an account whose inference may still have worked): nothing is listed, routing does
// not skip it, and only a request's own 401 holds it for requests. Its reads wait two minutes,
// doubling with each read refused after a hold's end, up to an hour; a read that works ends that.
func TestDevyreAReadRefusedAfterItsRenewalHoldsItsReadsNeverItsRequests(t *testing.T) {
	m, executor, read := devyreReadFixture(t, "fresh-1", "fresh-2")
	renewed, ok := m.RenewForRead(context.Background(), read)
	if !ok {
		t.Fatal("not renewed")
	}
	m.NoteReadRefused(context.Background(), renewed, invalidated)
	current, _ := m.GetByID(read.ID)
	if status := SignInListedStatusOf(current, time.Now()); status.State != SignInFine {
		t.Fatalf("listed %+v, want fine: a read proves no request's refusal", status)
	}
	if current.Unavailable || current.LastError != nil || current.devyreAPIRefused.count != 0 {
		t.Fatalf("unavailable %v, error %v, refusals %d: want requests untouched", current.Unavailable, current.LastError, current.devyreAPIRefused.count)
	}
	if _, passing := devyreAPIRefusalHold(current, "", time.Now()); passing {
		t.Fatal("routing reads a read's refusal as a hold")
	}
	until, answer, held := m.ReadHold(read.ID, "fresh-1")
	if !held || answer != invalidated || until.Before(time.Now().Add(readHoldFirst-time.Second)) || until.After(time.Now().Add(readHoldFirst+time.Second)) {
		t.Fatalf("reads held %v until %v (%q), want two minutes with the API's answer", held, until, answer)
	}
	if !ReadsHeld(current, time.Now()) {
		t.Fatal("the poller does not see the reads held")
	}
	// Held, a refused read moves nothing; another token's reads are not held.
	m.NoteReadRefused(context.Background(), renewed, invalidated)
	if again, _, _ := m.ReadHold(read.ID, "fresh-1"); !again.Equal(until) {
		t.Fatalf("the hold moved from %v to %v", until, again)
	}
	if _, _, other := m.ReadHold(read.ID, "another-token"); other {
		t.Fatal("another token's reads are held")
	}

	// Refused again after its hold's end: held twice as long, and no new renewal.
	m.mu.Lock()
	m.auths[read.ID].devyreReadRefused.until = time.Now().Add(-time.Second)
	m.mu.Unlock()
	if _, ok := m.RenewForRead(context.Background(), renewed); ok || executor.RefreshCalls() != 1 {
		t.Fatalf("renewed again in the same hold of reads (%d refreshes)", executor.RefreshCalls())
	}
	m.NoteReadRefused(context.Background(), renewed, invalidated)
	until, _, _ = m.ReadHold(read.ID, "fresh-1")
	if until.Before(time.Now().Add(2*readHoldFirst - time.Second)) {
		t.Fatalf("the second hold ends %v, want twice the first", until)
	}
	// Doubling stops at an hour.
	m.mu.Lock()
	m.auths[read.ID].devyreReadRefused.count = 20
	m.auths[read.ID].devyreReadRefused.until = time.Now().Add(-time.Second)
	m.mu.Unlock()
	m.NoteReadRefused(context.Background(), renewed, invalidated)
	until, _, _ = m.ReadHold(read.ID, "fresh-1")
	if until.After(time.Now().Add(readHoldMax + time.Second)) {
		t.Fatalf("the hold ends %v, past an hour", until)
	}
	// Days on, a refused read still renews nothing: once a hold of reads (round 12 of Anvil's
	// convenience audit, A/B's F4: once in six hours spent a refresh token four times a day through
	// a refusal that lasted days, the first renewal having shown a new token changes nothing).
	m.mu.Lock()
	m.auths[read.ID].devyreReadRefused.until = time.Now().Add(-time.Second)
	setReadRenewedAt(m.auths[read.ID], time.Now().Add(-72*time.Hour))
	m.mu.Unlock()
	if _, ok := m.RenewForRead(context.Background(), renewed); ok || executor.RefreshCalls() != 1 {
		t.Fatalf("days on: renewed again in the same hold of reads (%d refreshes)", executor.RefreshCalls())
	}

	// A read that works on its token: its reads go again.
	m.NoteReadAnswered(context.Background(), renewed)
	if _, _, held := m.ReadHold(read.ID, "fresh-1"); held {
		t.Fatal("reads still held after a read that worked")
	}
	// A refusal after it is another hold of reads: it renews once more, and once only.
	second, ok := m.RenewForRead(context.Background(), renewed)
	if !ok || authAccessToken(second) != "fresh-2" || executor.RefreshCalls() != 2 {
		t.Fatalf("a read worked, then refused: renewed %v with %q (%d refreshes)", ok, authAccessToken(second), executor.RefreshCalls())
	}
	m.NoteReadRefused(context.Background(), second, invalidated)
	if _, _, held := m.ReadHold(read.ID, "fresh-2"); !held {
		t.Fatal("the renewed token's refused read holds nothing")
	}
	m.mu.Lock()
	m.auths[read.ID].devyreReadRefused.until = time.Now().Add(-time.Second)
	m.mu.Unlock()
	if _, ok := m.RenewForRead(context.Background(), second); ok || executor.RefreshCalls() != 2 {
		t.Fatalf("renewed twice in one hold of reads (%d refreshes)", executor.RefreshCalls())
	}
	m.NoteReadAnswered(context.Background(), second)
	if _, _, held := m.ReadHold(read.ID, "fresh-2"); held {
		t.Fatal("reads still held after a read that worked")
	}
}

// A renewal for a read that failed in passing (no answer, a 5xx, a 429) spends nothing: the next
// refused read renews it, once; one the token endpoint answered spends the hold's renewal, whatever
// it answered (round 12 of Anvil's convenience audit, the review of A/B's F4).
func TestDevyreAReadsRenewalThatFailedInPassingSpendsNothing(t *testing.T) {
	m, executor, read := devyreReadFixture(t, "fresh-1")
	for _, passing := range []error{
		&tokenrefresh.Failure{Provider: "codex", Kind: tokenrefresh.KindServer, Status: http.StatusBadGateway},
		&tokenrefresh.Failure{Provider: "codex", Kind: tokenrefresh.KindRateLimited, Status: http.StatusTooManyRequests},
		&tokenrefresh.Failure{Provider: "codex", Kind: tokenrefresh.KindUnreachable, Err: errors.New("dial tcp: no such host")},
	} {
		executor.mu.Lock()
		executor.refreshErr = passing
		executor.mu.Unlock()
		if _, ok := m.RenewForRead(context.Background(), read); ok {
			t.Fatalf("%v: read again after a renewal that failed", passing)
		}
		current, _ := m.GetByID(read.ID)
		if readRenewalSpent(current) {
			t.Fatalf("%v: a renewal that failed in passing spent the hold's renewal", passing)
		}
	}
	// The token endpoint answers: the renewal is made, and spent.
	executor.mu.Lock()
	executor.refreshErr = nil
	executor.mu.Unlock()
	renewed, ok := m.RenewForRead(context.Background(), read)
	if !ok || authAccessToken(renewed) != "fresh-1" {
		t.Fatalf("renewed %v with %q, want the fresh token", ok, authAccessToken(renewed))
	}
	m.NoteReadRefused(context.Background(), renewed, invalidated)
	m.mu.Lock()
	m.auths[read.ID].devyreReadRefused.until = time.Now().Add(-time.Second)
	m.mu.Unlock()
	calls := executor.RefreshCalls()
	if _, ok := m.RenewForRead(context.Background(), renewed); ok || executor.RefreshCalls() != calls {
		t.Fatalf("renewed twice in one hold of reads (%d refreshes)", executor.RefreshCalls())
	}
	// An answer that refuses it (another 4xx) spends it as well.
	m2, executor2, read2 := devyreReadFixture(t, "fresh-1")
	executor2.mu.Lock()
	executor2.refreshErr = &tokenrefresh.Failure{Provider: "codex", Kind: tokenrefresh.KindRejected, Status: http.StatusBadRequest}
	executor2.mu.Unlock()
	if _, ok := m2.RenewForRead(context.Background(), read2); ok {
		t.Fatal("read again after a refused renewal")
	}
	rejected, _ := m2.GetByID(read2.ID)
	if !readRenewalSpent(rejected) {
		t.Fatal("a renewal the token endpoint answered spent nothing")
	}
}

// A read that works says nothing of a request's refusal: the hold a request's 401 put on the
// credential stays until its next try, and while it holds, a read renews nothing (its next try
// renews it).
func TestDevyreAReadThatWorksLeavesARequestsRefusalStanding(t *testing.T) {
	m, executor, read := devyreReadFixture(t, "fresh-1")
	m.MarkResult(context.Background(), Result{
		AuthID:   read.ID,
		Provider: "codex",
		SentWith: tokenDigest("stale-access-token"),
		Error:    &Error{Code: "unauthorized", Message: invalidated, HTTPStatus: 401},
	})
	held, _ := m.GetByID(read.ID)
	if !held.Unavailable || !apiRefused(held.LastError) {
		t.Fatalf("a request's 401 did not hold it: unavailable %v, %v", held.Unavailable, held.LastError)
	}
	if _, ok := m.RenewForRead(context.Background(), held); ok || executor.RefreshCalls() != 0 {
		t.Fatalf("a read renewed a token a request's refusal holds (%d refreshes)", executor.RefreshCalls())
	}
	if _, works := ReadWorksAt(held); works {
		t.Fatal("a read works before any read was answered")
	}
	// Windows' clock may give the refusal and the read that follows at once the same time.
	for !time.Now().After(held.devyreAPIRefused.at) {
		time.Sleep(time.Millisecond)
	}
	m.NoteReadAnswered(context.Background(), held)
	after, _ := m.GetByID(read.ID)
	if !after.Unavailable || !after.NextRetryAfter.Equal(held.NextRetryAfter) || after.devyreAPIRefused != held.devyreAPIRefused {
		t.Fatalf("a read that worked moved a request's refusal: unavailable %v, next try %v", after.Unavailable, after.NextRetryAfter)
	}
	// It says the API takes the token again (round 11 of Anvil's convenience audit, A1's rough
	// edge): a sign-in offered for a token refused for hours is withdrawn.
	if at, works := ReadWorksAt(after); !works || at.Before(held.devyreAPIRefused.at) {
		t.Fatalf("read works at %v (%v), want after the request's refusal", at, works)
	}
	// A request refused after it says the token is refused again.
	m.mu.Lock()
	m.auths[read.ID].devyreAPIRefused.at = time.Now().Add(time.Second)
	m.mu.Unlock()
	again, _ := m.GetByID(read.ID)
	if _, works := ReadWorksAt(again); works {
		t.Fatal("a read before the last request's refusal still says the token works")
	}
}

// Only the token endpoint's own refusal of the renewal ends the sign-in.
func TestDevyreAReadsRenewalTheTokenEndpointRefusesEndsTheSignIn(t *testing.T) {
	m, executor, read := devyreReadFixture(t)
	executor.refreshFail = true
	if _, ok := m.RenewForRead(context.Background(), read); ok {
		t.Fatal("read again after a refused renewal")
	}
	m.NoteReadRefused(context.Background(), read, invalidated)
	ended, _ := m.GetByID(read.ID)
	if status := SignInListedStatusOf(ended, time.Now()); status.State != SignInEnded {
		t.Fatalf("listed %+v, want ended", status)
	}
}

// A token that ran out says nothing by its 401: the refresh loop renews it, after a wake once the
// network answers, and no read renews it ahead of that; nor does an API key's 401 say anything.
func TestDevyreARefusedReadOfATokenThatRanOutOrAKeyChangesNothing(t *testing.T) {
	m, executor, read := devyreReadFixture(t, "fresh-access-token")
	m.mu.Lock()
	m.auths[read.ID].Metadata["expired"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	m.mu.Unlock()
	ran, _ := m.GetByID(read.ID)
	if _, ok := m.RenewForRead(context.Background(), ran); ok || executor.RefreshCalls() != 0 {
		t.Fatalf("renewed a token that ran out (%d refreshes)", executor.RefreshCalls())
	}
	m.NoteReadRefused(context.Background(), ran, invalidated)
	if after, _ := m.GetByID(read.ID); after.Unavailable || after.devyreReadRefused.token != "" {
		t.Fatalf("a token that ran out was held: %+v", after.devyreReadRefused)
	}

	// An inference-only token's read may be outside its scope: its requests alone judge it.
	long := &Auth{ID: "claude-long-read", Provider: "claude", Metadata: map[string]any{
		"access_token": "long-token",
		"scope":        "user:inference",
		"expired":      time.Now().Add(300 * 24 * time.Hour).UTC().Format(time.RFC3339),
	}}
	if _, err := m.Register(context.Background(), long); err != nil {
		t.Fatalf("register: %v", err)
	}
	if !InferenceOnly(long) {
		t.Fatal("the stand-in is no inference-only token")
	}
	if _, ok := m.RenewForRead(context.Background(), long); ok {
		t.Fatal("an inference-only token was renewed for a read")
	}
	m.NoteReadRefused(context.Background(), long, invalidated)
	if after, _ := m.GetByID(long.ID); after.Unavailable || after.devyreReadRefused.token != "" {
		t.Fatalf("an inference-only token's read refusal held it: %+v", after.devyreReadRefused)
	}

	key := &Auth{ID: "key-read", Provider: "codex", Attributes: map[string]string{"api_key": "sk-test"}, Metadata: map[string]any{"access_token": "sk-test"}}
	if _, err := m.Register(context.Background(), key); err != nil {
		t.Fatalf("register: %v", err)
	}
	m.NoteReadRefused(context.Background(), key, invalidated)
	if after, _ := m.GetByID(key.ID); after.Unavailable || after.devyreReadRefused.token != "" {
		t.Fatalf("an API key's read refusal held it: %+v", after.devyreReadRefused)
	}
}

// A restart within a hold of reads spends no other refresh token: the hold's one renewal is kept in
// the token file, as since when a request was refused is, and a read that works clears it there
// (round 13 of Anvil's convenience audit, A/B's F3: kept in memory, every restart through a refusal
// that lasted days renewed the token again, each a single-use refresh token spent).
func TestDevyreAReadsRenewalOutlastsARestartWithinItsHold(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	start := func(store *savingStore, metadata map[string]any, renewals ...string) (*Manager, *unauthorizedRefreshExecutor, *Auth) {
		t.Helper()
		executor := &unauthorizedRefreshExecutor{id: "codex", refreshTokens: map[string]string{}}
		if len(renewals) > 0 {
			executor.refreshTokens["chatgpt-read"] = renewals[0]
		}
		m := NewManager(store, nil, nil)
		m.RegisterExecutor(executor)
		// What the token file holds, and nothing of the run before: a restart.
		auth := &Auth{ID: "chatgpt-read", Provider: "codex", Metadata: metadata}
		if _, err := m.Register(context.Background(), auth); err != nil {
			t.Fatalf("register: %v", err)
		}
		held, _ := m.GetByID(auth.ID)
		return m, executor, held
	}
	store := &savingStore{}
	m, executor, read := start(store, map[string]any{
		"access_token":  "stale-access-token",
		"refresh_token": "read-refresh-token",
		"expired":       time.Now().Add(6 * 24 * time.Hour).UTC().Format(time.RFC3339),
	}, "fresh-1")
	renewed, ok := m.RenewForRead(context.Background(), read)
	if !ok || executor.RefreshCalls() != 1 {
		t.Fatalf("renewed %v after %d refreshes, want one renewal", ok, executor.RefreshCalls())
	}
	m.NoteReadRefused(context.Background(), renewed, invalidated)
	saved := store.last(read.ID)
	if _, kept := ReadRenewedAt(saved); !kept || authAccessToken(saved) != "fresh-1" {
		t.Fatalf("the token file keeps %v, want the renewed token and the hold's renewal", saved.Metadata)
	}

	// The router restarts mid-hold: the renewed token's reads are refused again.
	restarted, again, read := start(store, saved.Clone().Metadata, "fresh-2")
	if _, ok := restarted.RenewForRead(context.Background(), read); ok || again.RefreshCalls() != 0 {
		t.Fatalf("a restart renewed the token again in the same hold of reads (%d refreshes)", again.RefreshCalls())
	}
	restarted.NoteReadRefused(context.Background(), read, invalidated)
	if _, _, held := restarted.ReadHold(read.ID, "fresh-1"); !held {
		t.Fatal("the refused read after the restart holds nothing")
	}

	// A read that works ends the hold, in the file too: after another restart, a refusal renews once.
	restarted.NoteReadAnswered(context.Background(), read)
	if _, kept := ReadRenewedAt(store.last(read.ID)); kept {
		t.Fatalf("the token file keeps a renewal after a read worked: %v", store.last(read.ID).Metadata)
	}
	third, executor3, read := start(store, store.last(read.ID).Clone().Metadata, "fresh-3")
	if renewed, ok := third.RenewForRead(context.Background(), read); !ok || authAccessToken(renewed) != "fresh-3" || executor3.RefreshCalls() != 1 {
		t.Fatalf("a new hold after a read worked: renewed %v (%d refreshes)", ok, executor3.RefreshCalls())
	}
}

// The hold's renewal mark is a sign-in's own: a new sign-in of the account never takes it over.
func TestDevyreAReadsRenewalMarkIsASignInsOwn(t *testing.T) {
	if !IsAuthTokenPayloadKey(MetadataReadRenewedAt) {
		t.Fatal("a new sign-in would take over the old one's read renewal")
	}
}
