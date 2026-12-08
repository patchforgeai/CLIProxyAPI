package auth

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// devyre: round 16 of Anvil's convenience audit, A3: on a full disk a refresh was sent though its
// journal entry could not be written, so the single-use refresh token was spent with the new one in
// memory alone, and a crash lost the sign-in. While the access token has time, none is sent.

// fullDisk makes every write of the journal fail as a full disk does, until the returned func
// says the disk has room again.
func fullDisk(t *testing.T) (room func()) {
	t.Helper()
	return unwritableJournal(t, syscall.ENOSPC)
}

// unwritableJournal makes every write of the journal alone fail with errno (the token files' saves
// go on), until the returned func lets it be written again.
func unwritableJournal(t *testing.T, errno syscall.Errno) (writable func()) {
	t.Helper()
	var mu sync.Mutex
	failing := true
	original := journalWriteFile
	journalWriteFile = func(path string, data []byte) error {
		mu.Lock()
		stillFailing := failing
		mu.Unlock()
		if stillFailing {
			return &os.PathError{Op: "write", Path: path, Err: errno}
		}
		return original(path, data)
	}
	t.Cleanup(func() { journalWriteFile = original })
	return func() {
		mu.Lock()
		failing = false
		mu.Unlock()
	}
}

// A refresh due while the journal cannot be written is not sent; the credential says why, as a
// save that keeps failing does ("Can't save its sign-in: the disk is full" in a supervising app),
// serves on, and is tried again a second on, doubling; once the journal can be written, the refresh
// goes, and nothing is said any more.
func TestDevyreARefreshThatCannotBeJournaledWaitsWhileItsAccessTokenRuns(t *testing.T) {
	dir := t.TempDir()
	room := fullDisk(t)
	manager, executor, _, auth := signInTestManager(t, time.Hour)
	manager.SetRefreshJournal(dir)

	for try, wait := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		before := time.Now()
		manager.refreshAuth(context.Background(), auth.ID)
		if calls := executor.calls.Load(); calls != 0 {
			t.Fatalf("try %d: the refresh was sent %d times though its journal entry could not be written", try+1, calls)
		}
		pending, listed := manager.PendingSaveOf(auth.ID)
		if !listed || pending.Reason != SaveDiskFull || pending.Tries != try+1 {
			t.Fatalf("try %d: listed %t, %+v, want the full disk said, %d tries", try+1, listed, pending, try+1)
		}
		got := currentAuth(t, manager, auth.ID)
		if next := got.NextRefreshAfter.Sub(before); next < wait-time.Second/2 || next > wait+time.Second {
			t.Fatalf("try %d: tried again in %s, want %s", try+1, next, wait)
		}
		if status := SignInStatusOf(got); status.State != SignInFine || got.Unavailable {
			t.Fatalf("try %d: sign-in %+v, unavailable %t: a refresh not sent changed the sign-in", try+1, status, got.Unavailable)
		}
		if authRefreshToken(got) != "old-refresh" {
			t.Fatalf("try %d: the refresh token changed", try+1)
		}
	}
	if entries := journalEntries(t, dir); len(entries) != 0 {
		t.Fatalf("the journal holds %v though nothing was written", entries)
	}

	room()
	manager.refreshAuth(context.Background(), auth.ID)
	if calls := executor.calls.Load(); calls != 1 {
		t.Fatalf("once the journal can be written the refresh was sent %d times, want once", calls)
	}
	if authRefreshToken(currentAuth(t, manager, auth.ID)) != "next-refresh" {
		t.Fatal("the refresh's tokens were not kept")
	}
	if pending, listed := manager.PendingSaveOf(auth.ID); listed {
		t.Fatalf("still listed after the refresh went: %+v", pending)
	}
	if entries := journalEntries(t, dir); len(entries) != 0 {
		t.Fatalf("journal after the refresh landed = %v", entries)
	}
}

// Held, its tries never pass its last moment, LastTryLead before its access token ends; there, or
// with an access token run out already, it goes unjournaled, and the log says so.
func TestDevyreARefreshThatCannotBeJournaledGoesAtItsLastMoment(t *testing.T) {
	fullDisk(t)
	hook := logtest.NewGlobal()
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(make(log.LevelHooks)) })

	// Half a minute before its last moment, its tries a minute apart: tried again then, nothing sent.
	soon, soonExecutor, _, soonAuth := signInTestManager(t, tokenrefresh.LastTryLead+30*time.Second)
	soon.SetRefreshJournal(t.TempDir())
	soon.devyre.journal.held = map[string]*journalHold{soonAuth.ID: {since: time.Now(), tries: 9}}
	soon.refreshAuth(context.Background(), soonAuth.ID)
	got := currentAuth(t, soon, soonAuth.ID)
	expiry, _ := got.AccessTokenExpirationTime()
	if soonExecutor.calls.Load() != 0 || !got.NextRefreshAfter.Equal(expiry.Add(-tokenrefresh.LastTryLead)) {
		t.Fatalf("held with its tries a minute apart: sent %d, next try %s, want its last moment %s", soonExecutor.calls.Load(), got.NextRefreshAfter, expiry.Add(-tokenrefresh.LastTryLead))
	}

	for name, left := range map[string]time.Duration{"at its last moment": 90 * time.Second, "run out": -time.Minute} {
		hook.Reset()
		manager, executor, _, auth := signInTestManager(t, left)
		manager.SetRefreshJournal(t.TempDir())
		manager.refreshAuth(context.Background(), auth.ID)
		if calls := executor.calls.Load(); calls != 1 {
			t.Fatalf("%s: sent %d times, want once, unjournaled", name, calls)
		}
		said := false
		for _, entry := range hook.AllEntries() {
			if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "sent unjournaled") {
				said = true
			}
		}
		if !said {
			t.Fatalf("%s: the log does not say the refresh went unjournaled", name)
		}
		if _, listed := manager.PendingSaveOf(auth.ID); listed {
			t.Fatalf("%s: still listed as held after it went", name)
		}
	}
}

// Round 17 of Anvil's convenience audit, A3's review: a lost answer's token is tried again within
// tokenrefresh.LostAnswerTriesBy of it, which the journal's hold kept to its access token's last
// moment instead: an answer lost 43 and a half minutes before, the journal unwritable and three
// hours left on the access token, the refresh went three hours later, past the provider's while.
// Held, its last moment is the earlier of the two (refreshEnds.lastHeld), as a 429's hold's is.
func TestDevyreARefreshHeldForItsJournalGoesWithinALostAnswersWhile(t *testing.T) {
	fullDisk(t)
	hook := logtest.NewGlobal()
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(make(log.LevelHooks)) })
	lostAgo := func(manager *Manager, id string, ago time.Duration) time.Time {
		t.Helper()
		lostAt := time.Now().Add(-ago)
		manager.mu.Lock()
		manager.auths[id].devyreSignIn = signInRetry{reason: tokenrefresh.KindLost, since: lostAt, failures: 1, lostAt: lostAt}
		manager.mu.Unlock()
		return lostAt
	}

	// Its while ends in a minute and a half, within LastTryLead: sent now, unjournaled, said why.
	manager, executor, _, auth := signInTestManager(t, 3*time.Hour)
	manager.SetRefreshJournal(t.TempDir())
	lostAgo(manager, auth.ID, 43*time.Minute+30*time.Second)
	manager.refreshAuth(context.Background(), auth.ID)
	if calls := executor.calls.Load(); calls != 1 {
		t.Fatalf("an answer lost 43.5 minutes ago: sent %d times, want once, unjournaled, before its while ends", calls)
	}
	said := false
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "sent unjournaled: the while for its lost answer's token ends") {
			said = true
		}
	}
	if !said {
		t.Fatal("the log does not say the refresh went unjournaled for its lost answer's while")
	}

	// Its while's last moment half a minute ahead, its tries a minute apart: held until that moment.
	held, heldExecutor, _, heldAuth := signInTestManager(t, 3*time.Hour)
	held.SetRefreshJournal(t.TempDir())
	lostAt := lostAgo(held, heldAuth.ID, 42*time.Minute+30*time.Second)
	held.devyre.journal.held = map[string]*journalHold{heldAuth.ID: {since: time.Now(), tries: 9}}
	before := time.Now()
	held.refreshAuth(context.Background(), heldAuth.ID)
	last := lostAt.Add(tokenrefresh.LostAnswerTriesBy - tokenrefresh.LastTryLead)
	got := currentAuth(t, held, heldAuth.ID)
	if heldExecutor.calls.Load() != 0 || got.NextRefreshAfter.After(last) || got.NextRefreshAfter.Before(before) {
		t.Fatalf("held 42.5 minutes after the lost answer: sent %d, next try %s, want held until %s at the latest", heldExecutor.calls.Load(), got.NextRefreshAfter, last)
	}
}

// A refresh held for its journal says nothing of the sign-in to whoever asked: no answer came, the
// token is unspent (a read's renewal spends nothing on it).
func TestDevyreARefreshHeldForItsJournalIsNoAnswer(t *testing.T) {
	fullDisk(t)
	manager, _, _, auth := signInTestManager(t, time.Hour)
	manager.SetRefreshJournal(t.TempDir())
	_, err := manager.refreshAuthForRequest(context.Background(), auth.ID, "")
	if !errors.Is(err, ErrRefreshUnjournaled) || !errors.Is(err, tokenrefresh.ErrNotSent) || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("error = %v, want ErrRefreshUnjournaled, not sent, for a full disk", err)
	}
	if readRenewalAnswered(err) {
		t.Fatal("a refresh held for its journal spent a read's renewal")
	}
}

// The review of round 16's A3: a request whose access token the provider refused before its time
// asked for a refresh, which was held for its journal while the token's clock still ran, so the
// account failed every request for hours (days for ChatGPT). The token no longer serves: the
// refresh goes unjournaled, and the log says why. A read's renewal of the same token keeps holding:
// a read may be refused where requests are served.
func TestDevyreARequestsRefusedAccessTokenIsRefreshedUnjournaledOnAFullDisk(t *testing.T) {
	fullDisk(t)
	hook := logtest.NewGlobal()
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(make(log.LevelHooks)) })

	reading, readExecutor, _, read := signInTestManager(t, time.Hour)
	reading.SetRefreshJournal(t.TempDir())
	if _, err := reading.refreshAuthForRequest(context.Background(), read.ID, "old-access"); !errors.Is(err, ErrRefreshUnjournaled) || readExecutor.calls.Load() != 0 {
		t.Fatalf("a read's renewal: %v, sent %d times, want it held for its journal", err, readExecutor.calls.Load())
	}

	manager, executor, _, auth := signInTestManager(t, time.Hour)
	manager.SetRefreshJournal(t.TempDir())
	got, refreshed := manager.tryRefreshAfterUnauthorized(context.Background(), currentAuth(t, manager, auth.ID), &Error{HTTPStatus: http.StatusUnauthorized, Message: "401"}, false)
	if !refreshed || executor.calls.Load() != 1 || authRefreshToken(got) != "next-refresh" {
		t.Fatalf("after a request's 401: refreshed %t, sent %d times, want it sent once, unjournaled", refreshed, executor.calls.Load())
	}
	said := false
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "sent unjournaled: a request had its access token refused") {
			said = true
		}
	}
	if !said {
		t.Fatal("the log does not say the refresh went unjournaled for a refused access token")
	}
	if pending, listed := manager.PendingSaveOf(auth.ID); listed {
		t.Fatalf("still listed after it went: %+v", pending)
	}
}

// The review's nit: "Can't save its sign-in" stays only while the refresh is held for its journal.
// A save of the credential that lands once the journal can be written again ends it at once, and
// so does a new sign-in in its place, or its removal, not only its next refresh.
func TestDevyreAHeldRefreshIsSaidNoMoreOnceASaveLandsOrItsCredentialChanges(t *testing.T) {
	held := func(t *testing.T) (*Manager, *Auth) {
		manager, _, _, auth := signInTestManager(t, time.Hour)
		manager.SetRefreshJournal(t.TempDir())
		manager.refreshAuth(context.Background(), auth.ID)
		if _, listed := manager.PendingSaveOf(auth.ID); !listed {
			t.Fatal("the refresh held for its journal is not listed")
		}
		return manager, currentAuth(t, manager, auth.ID)
	}

	t.Run("a save lands once the journal can be written", func(t *testing.T) {
		room := fullDisk(t)
		manager, auth := held(t)
		room()
		manager.devyreNoteSave(auth, nil)
		if pending, listed := manager.PendingSaveOf(auth.ID); listed {
			t.Fatalf("listed after a save landed: %+v", pending)
		}
	})
	t.Run("signed in again", func(t *testing.T) {
		// The journal still cannot be written, so the new sign-in's save, which lands, leaves the
		// hold (journalSavedBeside): only its other refresh token ends it.
		fullDisk(t)
		manager, auth := held(t)
		again := auth.Clone()
		again.Metadata["refresh_token"] = "new-sign-in-refresh"
		again.Metadata["access_token"] = "new-sign-in-access"
		if _, err := manager.Update(context.Background(), again); err != nil {
			t.Fatal(err)
		}
		if pending, listed := manager.PendingSaveOf(auth.ID); listed {
			t.Fatalf("listed after a new sign-in replaced it: %+v", pending)
		}
	})
	t.Run("removed", func(t *testing.T) {
		fullDisk(t)
		manager, auth := held(t)
		manager.Remove(context.Background(), auth.ID)
		if pending, listed := manager.PendingSaveOf(auth.ID); listed {
			t.Fatalf("listed after it was removed: %+v", pending)
		}
	})
}

// The re-review: a journal that fails on its own (its file denied) while the token file's saves
// land. Each landed save ended the hold, and the next try started it again, its since now: the
// account's "Can't save its sign-in", said once it has lasted a minute, never came while every
// refresh was held. It stays, its since kept, until the journal can be written.
func TestDevyreAHeldRefreshIsSaidWhileItsJournalAloneCannotBeWritten(t *testing.T) {
	writable := unwritableJournal(t, syscall.EACCES)
	manager, executor, store, auth := signInTestManager(t, time.Hour)
	manager.SetRefreshJournal(t.TempDir())
	manager.refreshAuth(context.Background(), auth.ID)
	first, listed := manager.PendingSaveOf(auth.ID)
	if !listed || first.Reason != SaveDenied {
		t.Fatalf("listed %t, %+v: want the refresh held, the journal denied", listed, first)
	}

	for save := 1; save <= 3; save++ {
		// A save of the token file that lands: a change of the credential beside its tokens.
		label := "save " + strconv.Itoa(save)
		update := currentAuth(t, manager, auth.ID).Clone()
		update.Metadata["label"] = label
		if _, err := manager.Update(context.Background(), update); err != nil {
			t.Fatal(err)
		}
		store.mu.Lock()
		saved := store.saved[auth.ID]
		store.mu.Unlock()
		if saved == nil || saved.Metadata["label"] != label {
			t.Fatalf("save %d: the token file's save did not land", save)
		}
		// And the refresh, due again, held again.
		manager.refreshAuth(context.Background(), auth.ID)
		pending, listed := manager.PendingSaveOf(auth.ID)
		if !listed || pending.Reason != SaveDenied || !pending.Since.Equal(first.Since) || pending.Tries != save+1 {
			t.Fatalf("after save %d: listed %t, %+v, want the journal denied since %s, %d tries", save, listed, pending, first.Since, save+1)
		}
	}
	if calls := executor.calls.Load(); calls != 0 {
		t.Fatalf("the refresh was sent %d times while its journal could not be written", calls)
	}

	writable()
	manager.refreshAuth(context.Background(), auth.ID)
	if calls := executor.calls.Load(); calls != 1 {
		t.Fatalf("once the journal could be written the refresh was sent %d times, want once", calls)
	}
	if pending, listed := manager.PendingSaveOf(auth.ID); listed {
		t.Fatalf("still listed once the journal was written: %+v", pending)
	}
}
