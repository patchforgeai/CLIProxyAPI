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
