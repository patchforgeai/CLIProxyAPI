package authdir

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// One router at a time holds an auth folder: a second waits for the first to let go, and gives
// up after its wait.
func TestOneRouterAtATimeHoldsTheFolder(t *testing.T) {
	dir := t.TempDir()
	first, err := Acquire(dir, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if _, err := Acquire(dir, 250*time.Millisecond); !errors.Is(err, ErrHeld) {
		t.Fatalf("a second hold: %v, want ErrHeld", err)
	}
	if waited := time.Since(started); waited < 200*time.Millisecond {
		t.Fatalf("the second hold gave up after %s, before its wait", waited)
	}

	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = first.Release()
	}()
	second, err := Acquire(dir, 5*time.Second)
	if err != nil {
		t.Fatalf("a hold after the first let go: %v", err)
	}
	if err := second.Release(); err != nil {
		t.Fatal(err)
	}
	if err := second.Release(); err != nil {
		t.Fatalf("a second release: %v", err)
	}
}

func TestAFilesystemWithoutLocksIsSaidSo(t *testing.T) {
	tryLockHook = func(*os.File) (bool, error) { return false, unsupportedForTest }
	t.Cleanup(func() { tryLockHook = nil })
	if _, err := Acquire(t.TempDir(), time.Second); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Acquire() = %v, want ErrUnsupported", err)
	}
}

// Round 8 of Anvil's convenience audit, A4's F7: a hung router left by a crashed server held the
// folder for good, unnamed. The holder says who it is in the lock file (its pid, its parent's, its
// program), which another process reads past the byte Windows locks, and a router that finds the
// folder held names it; one that lets go clears it.
func TestTheHolderSaysWhoItIs(t *testing.T) {
	dir := t.TempDir()
	if _, named := ReadHolder(dir); named {
		t.Fatal("a folder no router took names a holder")
	}
	lock, err := Acquire(dir, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	holder, named := ReadHolder(dir)
	program, _ := os.Executable()
	if !named || holder.PID != os.Getpid() || holder.Parent != os.Getppid() || holder.Program != program || holder.Since == "" {
		t.Fatalf("holder = %+v (%t), want this process, its parent and its program", holder, named)
	}
	_, err = Acquire(dir, 50*time.Millisecond)
	if !errors.Is(err, ErrHeld) || !strings.Contains(err.Error(), fmt.Sprintf("pid %d (%s", os.Getpid(), program)) {
		t.Fatalf("a second hold: %v, want ErrHeld naming the holder", err)
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	if holder, named := ReadHolder(dir); named {
		t.Fatalf("after the release the folder names %+v", holder)
	}
}

// Round 15 of Anvil's convenience audit, A/B's F6: a router draining its refreshes before a planned
// stop may hold the folder up to their own limit, past a new router's wait, which then failed and
// had its server end the draining one as stale. The holder says until when it drains, and a new
// router waits for it that long, then gives up on one that still holds it.
func TestARouterStartedWhileAnotherDrainsWaitsForIt(t *testing.T) {
	dir := t.TempDir()
	first, err := Acquire(dir, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(700 * time.Millisecond)
	first.Draining(until)
	holder, named := ReadHolder(dir)
	if said, draining := holder.drainingUntil(); !named || !draining || !said.Equal(until.UTC()) {
		t.Fatalf("holder = %+v, want it draining until %s", holder, until)
	}
	if holder.PID != os.Getpid() || holder.Since == "" {
		t.Fatalf("draining, the holder = %+v, want it named still", holder)
	}
	go func() {
		time.Sleep(400 * time.Millisecond)
		_ = first.Release()
	}()
	started := time.Now()
	second, err := Acquire(dir, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("a hold while the first drained: %v, want it once the first let go", err)
	}
	if waited := time.Since(started); waited < 300*time.Millisecond {
		t.Fatalf("the hold came after %s, before the first let go", waited)
	}
	if holder, _ := ReadHolder(dir); holder.DrainingUntil != "" {
		t.Fatalf("the new holder says it drains: %+v", holder)
	}
	// One whose drain is over and that still holds the folder is waited for no more.
	second.Draining(time.Now().Add(200 * time.Millisecond))
	started = time.Now()
	if _, err := Acquire(dir, 50*time.Millisecond); !errors.Is(err, ErrHeld) {
		t.Fatalf("a hold past the drain's end: %v, want ErrHeld", err)
	}
	if waited := time.Since(started); waited < 200*time.Millisecond || waited > 2*time.Second {
		t.Fatalf("gave up after %s, want the drain's end and a poll", waited)
	}
	// Round 15's review of F6: a drain said to end further ahead than any drain lasts (a clock set
	// back since it was written) is waited for no longer than any other holder.
	second.Draining(time.Now().Add(time.Hour))
	gaveUp := make(chan error, 1)
	started = time.Now()
	go func() {
		_, err := Acquire(dir, 50*time.Millisecond)
		gaveUp <- err
	}()
	select {
	case err := <-gaveUp:
		if !errors.Is(err, ErrHeld) {
			t.Fatalf("a hold beside a drain an hour ahead: %v, want ErrHeld", err)
		}
		if waited := time.Since(started); waited > 2*time.Second {
			t.Fatalf("gave up after %s, want the wait alone", waited)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting after 5 s for a drain said to end in an hour")
	}
	// Drained, it is waited for as any holder is: the wait alone.
	second.Draining(time.Now().Add(10 * time.Second))
	second.Drained()
	if holder, _ := ReadHolder(dir); holder.DrainingUntil != "" || holder.PID != os.Getpid() {
		t.Fatalf("drained, the holder = %+v, want it named and draining no more", holder)
	}
	started = time.Now()
	if _, err := Acquire(dir, 50*time.Millisecond); !errors.Is(err, ErrHeld) {
		t.Fatalf("a hold beside a drained router: %v, want ErrHeld", err)
	}
	if waited := time.Since(started); waited > 2*time.Second {
		t.Fatalf("gave up after %s beside a drained router, want the wait alone", waited)
	}
	if err := second.Release(); err != nil {
		t.Fatal(err)
	}
}
