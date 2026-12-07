// Package authdir is the router's hold on its auth folder (devyre/README.md, "No refresh is
// lost"): one router at a time refreshes the credentials of a folder. A refresh token is single
// use, so two routers on one folder (an old one still exiting while its replacement starts, which
// Anvil's supervisor does on a restart) can spend the same token, and the one that loses gets
// invalid_grant: a sign-in lost for good.
//
// The router that holds a folder says who it is in the lock file (Holder: its pid, its parent's,
// its program, since when), and one that finds the folder held names that router. A router whose
// server crashed and that then hung held the folder for good, and every router started after it
// waited, failed and was started again, the accounts "not running" with no cause shown (round 8 of
// Anvil's convenience audit, A4's F7): its supervisor reads the holder and ends a router left by a
// server that is gone, or says what holds the folder.
package authdir

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// FileName is the lock file in the auth folder. It does not end in .json, so neither the
// watcher nor a listing takes it for an auth file.
const FileName = ".router.lock"

// pollEvery is how often a wait for the folder tries again.
const pollEvery = 100 * time.Millisecond

// LongestDrain is the longest a router waits for its refreshes in flight before a planned stop
// (coreauth.PlannedRefreshDrainWait, which a test holds equal to it). A record that says a drain
// ends further ahead than this and a poll was not written by this clock (one set back since, or a
// record not to be believed), and is waited for no longer than any other holder: waiting for it
// would keep each router started after it past its supervisor's readiness limit (Anvil's 30 s),
// ended as not ready, never failing on the hold that would end the stale holder (round 15 of
// Anvil's convenience audit, the review of A/B's F6).
const LongestDrain = 31 * time.Second

// tryLockHook, when set (tests), stands in for tryLock.
var tryLockHook func(*os.File) (bool, error)

// ErrHeld: another process holds the folder.
var ErrHeld = errors.New("another router holds the auth folder")

// ExitHeld is the code a router exits with when another holds its auth folder (EX_TEMPFAIL): its
// supervisor reads the holder's record then (ReadHolder), and any other failure exits 1.
const ExitHeld = 75

// ErrUnsupported: the folder's filesystem takes no lock (some network and FUSE ones). A router
// then runs without one, as before there was any.
var ErrUnsupported = errors.New("the auth folder's filesystem takes no lock")

// unheld is set while the router runs without a hold on its auth folder, its filesystem taking
// no lock (SetUnheld): what its credentials listing says, so a supervising app says it where the
// person sees the accounts (Anvil's round 5 convenience audit, A4: a log line alone said it).
var unheld atomic.Bool

// SetUnheld says whether the router runs without a hold on its auth folder (ErrUnsupported).
func SetUnheld(without bool) { unheld.Store(without) }

// Unheld reports whether the router runs without a hold on its auth folder.
func Unheld() bool { return unheld.Load() }

// Lock is a held auth folder.
type Lock struct {
	file   *os.File
	path   string
	holder Holder
}

// Holder is what the router that holds a folder writes of itself in the lock file, after its
// first byte (the byte the lock covers on Windows, which no other process may read there).
type Holder struct {
	// PID is the router's process.
	PID int `json:"pid"`
	// Parent is the process that started it: its supervising server, whose end leaves it stale.
	Parent int `json:"parent"`
	// Program is the router's executable, by its path (os.Executable): what tells it from a
	// process that took its pid since.
	Program string `json:"program"`
	// Since is when it took the hold (RFC 3339).
	Since string `json:"since"`
	// DrainingUntil is, once it stops for a planned stop, until when it waits for its refreshes in
	// flight (RFC 3339; Lock.Draining): a router started meanwhile waits for it that long.
	DrainingUntil string `json:"draining_until,omitempty"`
}

// drainingUntil is the end of the holder's drain (DrainingUntil); false where it says none.
func (h Holder) drainingUntil() (time.Time, bool) {
	if h.DrainingUntil == "" {
		return time.Time{}, false
	}
	until, err := time.Parse(time.RFC3339, h.DrainingUntil)
	return until, err == nil
}

// believedDrain is the end of the holder's drain as of now: false where it says none, and where
// it says one further ahead than LongestDrain and a poll.
func (h Holder) believedDrain(now time.Time) (time.Time, bool) {
	until, draining := h.drainingUntil()
	if !draining || until.After(now.Add(LongestDrain+pollEvery)) {
		return time.Time{}, false
	}
	return until, true
}

// holderOffset is where the holder's record starts in the lock file.
const holderOffset = 1

// String names the holder for a log line or an error.
func (h Holder) String() string {
	return fmt.Sprintf("pid %d (%s, started by pid %d, holding since %s)", h.PID, h.Program, h.Parent, h.Since)
}

// ReadHolder reads what the router that holds (or last held) dir wrote of itself; false when the
// lock file holds no record (no router took it yet, or the last one let go).
func ReadHolder(dir string) (Holder, bool) {
	file, err := os.Open(filepath.Join(dir, FileName))
	if err != nil {
		return Holder{}, false
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.NewSectionReader(file, holderOffset, 4096))
	if err != nil {
		return Holder{}, false
	}
	var holder Holder
	if json.Unmarshal(bytes.TrimSpace(data), &holder) != nil || holder.PID <= 0 {
		return Holder{}, false
	}
	return holder, true
}

// writeHolder writes this process's record into the lock file it holds. A record that cannot be
// written takes nothing from the hold: the folder is held all the same, its holder unnamed.
func writeHolder(file *os.File, holder Holder) {
	record, err := json.Marshal(holder)
	if err != nil {
		return
	}
	content := append([]byte(strings.Repeat("\n", holderOffset)), record...)
	content = append(content, '\n')
	if file.Truncate(0) == nil {
		_, _ = file.WriteAt(content, 0)
	}
}

// Acquire holds dir for this process, waiting up to wait for another process that holds it to
// let go (or exit, which lets go for it). It fails with ErrHeld when that one still holds it, and
// with ErrUnsupported where the filesystem takes no lock.
func Acquire(dir string, wait time.Duration) (*Lock, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("authdir: create %s: %w", dir, err)
	}
	path := filepath.Join(dir, FileName)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("authdir: open %s: %w", path, err)
	}
	deadline := time.Now().Add(wait)
	for {
		lock := tryLock
		if tryLockHook != nil {
			lock = tryLockHook
		}
		held, errLock := lock(file)
		if errLock != nil {
			_ = file.Close()
			if lockUnsupported(errLock) {
				return nil, fmt.Errorf("authdir: lock %s: %w (%w)", path, ErrUnsupported, errLock)
			}
			return nil, fmt.Errorf("authdir: lock %s: %w", path, errLock)
		}
		if held {
			program, errProgram := os.Executable()
			if errProgram != nil {
				program = ""
			}
			holder := Holder{
				PID:     os.Getpid(),
				Parent:  os.Getppid(),
				Program: program,
				Since:   time.Now().UTC().Format(time.RFC3339),
			}
			writeHolder(file, holder)
			return &Lock{file: file, path: path, holder: holder}, nil
		}
		if !time.Now().Before(deadline) {
			holder, named := ReadHolder(dir)
			// One draining its refreshes before a planned stop is waited for until the end it says
			// and a poll more, however long the wait was: ended then, it is gone or stale. An end
			// further ahead than any drain lasts is not believed (LongestDrain).
			if until, draining := holder.believedDrain(time.Now()); named && draining && until.Add(pollEvery).After(deadline) {
				deadline = until.Add(pollEvery)
				time.Sleep(pollEvery)
				continue
			}
			_ = file.Close()
			if named {
				return nil, fmt.Errorf("authdir: %s: %w: %s", dir, ErrHeld, holder)
			}
			return nil, fmt.Errorf("authdir: %s: %w", dir, ErrHeld)
		}
		time.Sleep(pollEvery)
	}
}

// Draining says in the lock file until when this router waits for its refreshes in flight before
// a planned stop, which a router started meanwhile waits for (Acquire), and its supervisor leaves
// it to finish (Anvil's supervisor.ts, `leaveDraining`). Said only while refreshes are in flight:
// Drained takes it back once they ended.
func (l *Lock) Draining(until time.Time) {
	if l == nil || l.file == nil {
		return
	}
	l.holder.DrainingUntil = until.UTC().Format(time.RFC3339Nano)
	writeHolder(l.file, l.holder)
}

// Drained says in the lock file that this router waits for no refresh any more: what is left of
// its stop is waited for no longer than any other holder's, and its supervisor ends it where it
// hangs there.
func (l *Lock) Drained() {
	if l == nil || l.file == nil || l.holder.DrainingUntil == "" {
		return
	}
	l.holder.DrainingUntil = ""
	writeHolder(l.file, l.holder)
}

// Release lets go of the folder, its record cleared first. Exiting lets go too, the record left.
func (l *Lock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	_ = l.file.Truncate(0)
	unlock(l.file)
	err := l.file.Close()
	l.file = nil
	return err
}
