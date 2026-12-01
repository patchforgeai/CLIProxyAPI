package auth

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
)

// devyre: round 4 of Anvil's convenience audit, A3: a sign-out after an answer that never landed
// looked random. The journal says which, across a restart, and the ended sign-in says why.

func journalEntries(t *testing.T, dir string) map[string]journalEntry {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, RefreshJournalName))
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
