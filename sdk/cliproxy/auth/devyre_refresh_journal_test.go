package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authseal"
)

// devyre: round 4 of Anvil's convenience audit, A3: a sign-out after an answer that never landed
// looked random. The journal says which, across a restart, and the ended sign-in says why.

func journalEntries(t *testing.T, dir string) map[string]journalEntry {
	t.Helper()
	data, err := authseal.ReadFile(filepath.Join(dir, RefreshJournalName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var entries map[string]journalEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestDevyreARefreshThatLandsLeavesNothingInTheJournal(t *testing.T) {
	dir := t.TempDir()
	manager, _, _, auth := signInTestManager(t, -time.Hour)
	manager.SetRefreshJournal(dir)
	manager.refreshAuth(context.Background(), auth.ID)
	if entries := journalEntries(t, dir); len(entries) != 0 {
		t.Fatalf("journal after a refresh that landed = %v", entries)
	}
	// One that failed in passing, its request never sent: nothing either.
	unreachable := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindUnreachable, Err: errors.New("dial: no route to host")}
	manager2, _, _, auth2 := signInTestManager(t, -time.Hour, unreachable)
	manager2.SetRefreshJournal(dir)
	manager2.refreshAuth(context.Background(), auth2.ID)
	if entries := journalEntries(t, dir); len(entries) != 0 {
		t.Fatalf("journal after a passing failure = %v", entries)
	}
}

func TestDevyreASignInThatEndsAfterARouterEndedMidRefreshSaysWhy(t *testing.T) {
	dir := t.TempDir()
	// The router before ended with a refresh on the wire: its entry stayed.
	before, _, _, ghost := signInTestManager(t, -time.Hour)
	before.SetRefreshJournal(dir)
	before.journalBegin(currentAuth(t, before, ghost.ID))
	if entries := journalEntries(t, dir); len(entries) != 1 {
		t.Fatalf("journal while a refresh is on the wire = %v", entries)
	}
	// The next router: its first refresh meets the spent token's invalid grant.
	refused := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindRefused, Status: 400, Code: "invalid_grant", Description: "Refresh token not found or invalid"}
	manager, _, _, auth := signInTestManager(t, -time.Hour, refused)
	manager.SetRefreshJournal(dir)
	manager.refreshAuth(context.Background(), auth.ID)
	status := SignInStatusOf(currentAuth(t, manager, auth.ID))
	if status.State != SignInEnded || status.Cause != SignInCauseAnswerLost {
		t.Fatalf("sign-in = %+v, want ended with its answer lost", status)
	}
	if entries := journalEntries(t, dir); len(entries) != 0 {
		t.Fatalf("journal once told = %v", entries)
	}
}

// Round 17 of Anvil's convenience audit, A3's review: a router that ended with a refresh on the wire
// left its entry, and the next marked its answer lost and did nothing more: its token went again
// when its access token was due, hours on, and a 429 to that try could put the next past the while
// the provider may still take a spent token (tokenrefresh.LostAnswerTriesBy). The start puts back
// when the refresh was sent and tries the token at once, its tries kept within that while.
func TestDevyreALostAnswerARestartLearnsOfIsTriedAtOnceWithinItsWhile(t *testing.T) {
	dir := t.TempDir()
	before, _, _, ghost := signInTestManager(t, 3*time.Hour)
	before.SetRefreshJournal(dir)
	sentFrom := time.Now()
	if err := before.journalBegin(currentAuth(t, before, ghost.ID)); err != nil {
		t.Fatal(err)
	}
	sentTo := time.Now()
	entries := journalEntries(t, dir)
	if len(entries) != 1 {
		t.Fatalf("journal while a refresh is on the wire = %v", entries)
	}
	for _, entry := range entries {
		if entry.Sent.Before(sentFrom.Truncate(time.Second)) || entry.Sent.After(sentTo) {
			t.Fatalf("the entry says it was sent at %s, want between %s and %s", entry.Sent, sentFrom, sentTo)
		}
	}

	limited := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindRateLimited, Status: 429, Wait: time.Hour, Said: true}
	manager, executor, _, auth := signInTestManager(t, 3*time.Hour, limited)
	manager.SetRefreshJournal(dir)
	got := currentAuth(t, manager, auth.ID)
	lostAt := got.devyreSignIn.lostAt
	if lostAt.Before(sentFrom.Truncate(time.Second)) || lostAt.After(sentTo) {
		t.Fatalf("lost at %s after the start, want when the refresh was sent (%s)", lostAt, sentFrom)
	}
	now := time.Now()
	if !manager.shouldRefresh(got, now) {
		t.Fatal("the lost answer's token is not due at the start")
	}
	if at, ok := nextRefreshCheckAt(now, got, time.Minute); !ok || at.After(now) {
		t.Fatalf("its first refresh check at %s (%t), want now", at, ok)
	}
	if status := SignInStatusOf(got); status.State != SignInFine {
		t.Fatalf("sign-in %+v at the start, want fine: nothing failed that the start knows of", status)
	}

	// Tried, a 429 of an hour: the next try stays within the while, as one lost on the wire does.
	manager.refreshAuth(context.Background(), auth.ID)
	if calls := executor.calls.Load(); calls != 1 {
		t.Fatalf("the token was tried %d times, want once", calls)
	}
	got = currentAuth(t, manager, auth.ID)
	if want := lostAt.Add(tokenrefresh.LostAnswerTriesBy - tokenrefresh.LastTryLead); !got.NextRefreshAfter.Equal(want) {
		t.Fatalf("next try at %s after the 429, want %s, within the while for the lost answer's token", got.NextRefreshAfter, want)
	}
}

func TestDevyreASignInThatEndsAfterAnAnswerLostOnTheWireSaysWhy(t *testing.T) {
	lost := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindLost, Err: errors.New("read: connection reset")}
	refused := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindRefused, Status: 400, Code: "invalid_grant", Description: "Refresh token not found or invalid"}
	manager, _, _, auth := signInTestManager(t, -time.Hour, lost, refused)
	manager.SetRefreshJournal(t.TempDir())
	manager.refreshAuth(context.Background(), auth.ID)
	manager.mu.Lock()
	manager.auths[auth.ID].NextRefreshAfter = time.Time{}
	manager.mu.Unlock()
	manager.refreshAuth(context.Background(), auth.ID)
	if status := SignInStatusOf(currentAuth(t, manager, auth.ID)); status.State != SignInEnded || status.Cause != SignInCauseAnswerLost {
		t.Fatalf("sign-in = %+v, want ended with its answer lost", status)
	}
	// An end with no answer lost says no cause.
	plain, _, _, other := signInTestManager(t, -time.Hour, claudeTimeLimit)
	plain.refreshAuth(context.Background(), other.ID)
	if status := SignInStatusOf(currentAuth(t, plain, other.ID)); status.State != SignInEnded || status.Cause != "" {
		t.Fatalf("sign-in = %+v, want ended with no cause", status)
	}
}

// journalPlant leaves the journal a router before would have: index's refresh, sent with token,
// whose answer never landed.
func journalPlant(t *testing.T, dir, index, token string) {
	t.Helper()
	data, err := json.Marshal(map[string]journalEntry{index: {Token: token}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, RefreshJournalName), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The attack on round 4's fixes, J1 (round2/probes/zz_attack_journal_test.go): the router before
// ended after a refresh's tokens were saved but before its entry went. The file holds another
// refresh token than the entry's: nothing was lost, and a sign-in that later ends at its time
// limit said "answer lost" all the same. Nor is a time limit ever told so.
func TestDevyreAStaleEntryNeverSaysAnAnswerWasLost(t *testing.T) {
	dir := t.TempDir()
	manager, _, _, auth := signInTestManager(t, -time.Hour, claudeTimeLimit)
	journalPlant(t, dir, currentAuth(t, manager, auth.ID).SignInIndex(), tokenDigest("an-older-refresh-token-whose-answer-landed"))
	manager.SetRefreshJournal(dir)
	manager.refreshAuth(context.Background(), auth.ID)
	if status := SignInStatusOf(currentAuth(t, manager, auth.ID)); status.State != SignInEnded || status.Cause != "" {
		t.Fatalf("J1: sign-in = %+v, want ended at its time limit with no cause", status)
	}
	// The entry's own token, its answer lost: the time limit is still no lost answer.
	dir2 := t.TempDir()
	limited, _, _, other := signInTestManager(t, -time.Hour, claudeTimeLimit)
	current := currentAuth(t, limited, other.ID)
	journalPlant(t, dir2, current.SignInIndex(), tokenDigest(authRefreshToken(current)))
	limited.SetRefreshJournal(dir2)
	limited.refreshAuth(context.Background(), other.ID)
	if status := SignInStatusOf(currentAuth(t, limited, other.ID)); status.State != SignInEnded || status.Cause != "" {
		t.Fatalf("time limit: sign-in = %+v, want ended with no cause", status)
	}
	if entries := journalEntries(t, dir2); len(entries) != 0 {
		t.Fatalf("journal once the sign-in ended = %v", entries)
	}
}

// J2: the router before ended mid-refresh (its token spent). After the start, the first refresh
// does not get out (the network is not up past the start's wait), then the spent token's invalid
// grant: the lost answer stays known through the failure that spent nothing.
func TestDevyreALostAnswerStaysKnownThroughARefreshThatDidNotGetOut(t *testing.T) {
	dir := t.TempDir()
	unreachable := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindUnreachable, Err: errors.New("dial: no route to host")}
	refused := &tokenrefresh.Failure{Provider: "claude", Kind: tokenrefresh.KindRefused, Status: 400, Code: "invalid_grant", Description: "Refresh token not found or invalid"}
	manager, _, _, auth := signInTestManager(t, -time.Hour, unreachable, refused)
	current := currentAuth(t, manager, auth.ID)
	journalPlant(t, dir, current.SignInIndex(), tokenDigest(authRefreshToken(current)))
	manager.SetRefreshJournal(dir)
	manager.refreshAuth(context.Background(), auth.ID)
	if entries := journalEntries(t, dir); len(entries) != 1 {
		t.Fatalf("journal after a refresh that did not get out = %v, want the lost answer kept", entries)
	}
	manager.mu.Lock()
	manager.auths[auth.ID].NextRefreshAfter = time.Time{}
	manager.mu.Unlock()
	manager.refreshAuth(context.Background(), auth.ID)
	if status := SignInStatusOf(currentAuth(t, manager, auth.ID)); status.State != SignInEnded || status.Cause != SignInCauseAnswerLost {
		t.Fatalf("J2: sign-in = %+v, want ended with its answer lost", status)
	}
}

// sealAuthFiles gives the process a key for the auth files, as Anvil's router always has.
func sealAuthFiles(t *testing.T) {
	t.Helper()
	if err := authseal.SetKey(bytes.Repeat([]byte{9}, authseal.KeySize)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authseal.SetKey(nil) })
}

// noSaveRetries keeps a failed save from being tried again on its own: the router "ends" first.
func noSaveRetries(t *testing.T) {
	t.Helper()
	base, ceiling := saveRetryBase, saveRetryMax
	saveRetryBase, saveRetryMax = time.Hour, time.Hour
	t.Cleanup(func() { saveRetryBase, saveRetryMax = base, ceiling })
}

// Round 8 of Anvil's convenience audit, A3's F5: rotated tokens whose save failed (a locked token
// file, a full disk) were held in memory alone, and the journal kept a digest: a crash or a kill
// before a save landed lost the sign-in, its file holding the spent refresh token. The answer is
// journaled, sealed, before its save is asked for, and the next start puts it back and saves it.
func TestDevyreAnAnswerWhoseSaveNeverLandedIsPutBackAtTheNextStart(t *testing.T) {
	sealAuthFiles(t)
	noSaveRetries(t)
	dir := t.TempDir()
	store := newFlakyStore(0)
	manager := NewManager(store, &RoundRobinSelector{}, nil)
	manager.RegisterExecutor(&followingExecutor{schedulerProviderTestExecutor: schedulerProviderTestExecutor{provider: "claude"}, store: &store.memoryAuthTestStore})
	if _, err := manager.Register(context.Background(), refreshableAuth("claude-a.json")); err != nil {
		t.Fatal(err)
	}
	manager.SetRefreshJournal(dir)
	store.mu.Lock()
	store.failures = 100
	store.mu.Unlock()
	manager.refreshAuth(context.Background(), "claude-a.json")
	if got := savedRefreshToken(&store.memoryAuthTestStore, "claude-a.json"); got != "spent-refresh" {
		t.Fatalf("the file holds %q, want the spent token while every save fails", got)
	}
	// Sealed as the token files are: no token reads in the journal.
	raw, err := os.ReadFile(filepath.Join(dir, RefreshJournalName))
	if err != nil {
		t.Fatal(err)
	}
	if !authseal.IsSealed(raw) || bytes.Contains(raw, []byte("rotated")) {
		t.Fatalf("the journal is not sealed: %q", raw)
	}

	// The router is killed (no flush); the next one loads the file with the spent token.
	next := newMemoryAuthTestStore()
	store.mu.Lock()
	for id, auth := range store.auths {
		next.auths[id] = auth.Clone()
	}
	store.mu.Unlock()
	manager2 := NewManager(next, &RoundRobinSelector{}, nil)
	if err := manager2.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	manager2.SetRefreshJournal(dir)
	got := currentAuth(t, manager2, "claude-a.json")
	if authRefreshToken(got) != "rotated-refresh" || authAccessToken(got) != "rotated-access" {
		t.Fatalf("after the start the credential holds %q, want the answer put back", authRefreshToken(got))
	}
	if saved := savedRefreshToken(next, "claude-a.json"); saved != "rotated-refresh" {
		t.Fatalf("the file holds %q after the start, want the answer saved", saved)
	}
	// Saved, nothing of it is left, nor is its refresh an answer lost.
	if entries := journalEntries(t, dir); len(entries) != 0 {
		t.Fatalf("journal once the answer landed = %v", entries)
	}
}

// Without a key the journal holds digests alone, as before: no token in a plaintext file.
func TestDevyreWithoutAKeyTheJournalKeepsNoTokens(t *testing.T) {
	noSaveRetries(t)
	dir := t.TempDir()
	store := newFlakyStore(0)
	manager := NewManager(store, &RoundRobinSelector{}, nil)
	manager.RegisterExecutor(&followingExecutor{schedulerProviderTestExecutor: schedulerProviderTestExecutor{provider: "claude"}, store: &store.memoryAuthTestStore})
	if _, err := manager.Register(context.Background(), refreshableAuth("claude-a.json")); err != nil {
		t.Fatal(err)
	}
	manager.SetRefreshJournal(dir)
	store.mu.Lock()
	store.failures = 100
	store.mu.Unlock()
	manager.refreshAuth(context.Background(), "claude-a.json")
	raw, err := os.ReadFile(filepath.Join(dir, RefreshJournalName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("rotated")) || bytes.Contains(raw, []byte("answer")) {
		t.Fatalf("an unsealed journal holds tokens: %q", raw)
	}
}

// An answer is put back only over a token it replaced: a file that holds another sign-in's, or the
// answer's own, keeps what it holds, and the answer goes.
func TestDevyreAJournaledAnswerNeverReplacesAnotherSignIn(t *testing.T) {
	sealAuthFiles(t)
	for name, held := range map[string]string{"another sign-in": "a-newer-sign-in", "the answer's own": "rotated-refresh"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			store := newMemoryAuthTestStore()
			auth := refreshableAuth("claude-a.json")
			auth.Metadata["refresh_token"] = held
			store.auths[auth.ID] = auth
			manager := NewManager(store, &RoundRobinSelector{}, nil)
			if err := manager.Load(context.Background()); err != nil {
				t.Fatal(err)
			}
			index := currentAuth(t, manager, auth.ID).SignInIndex()
			data, err := json.Marshal(map[string]journalEntry{index: {Answer: &journalAnswer{
				Tokens:   map[string]any{"access_token": "rotated-access", "refresh_token": "rotated-refresh"},
				Replaces: []string{tokenDigest("spent-refresh")},
			}}})
			if err != nil {
				t.Fatal(err)
			}
			if err := authseal.WriteFile(filepath.Join(dir, RefreshJournalName), data); err != nil {
				t.Fatal(err)
			}
			manager.SetRefreshJournal(dir)
			if got := authRefreshToken(currentAuth(t, manager, auth.ID)); got != held {
				t.Fatalf("the credential holds %q, want %q kept", got, held)
			}
			if entries := journalEntries(t, dir); len(entries) != 0 {
				t.Fatalf("journal = %v, want the answer dropped", entries)
			}
		})
	}
}
