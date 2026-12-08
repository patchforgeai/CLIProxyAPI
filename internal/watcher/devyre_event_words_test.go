package watcher

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fsnotify/fsnotify"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// devyre: a token file saved by an atomic replace raises a remove (or a rename) of its path, and
// the watcher logged it in the words of a removal: "auth file changed (REMOVE): …, processing
// incrementally", the same line a file really removed got (round 17 of Anvil's convenience audit,
// A9: 398 such lines in a Mac's router log, each a save). Each says what happened now.
func TestDevyreWatcherSaysAReplaceAndARemovalApart(t *testing.T) {
	hook := logtest.NewGlobal()
	defer hook.Reset()
	level := log.GetLevel()
	log.SetLevel(log.InfoLevel)
	defer log.SetLevel(level)

	authDir := t.TempDir()
	path := filepath.Join(authDir, "replaced.json")
	if err := os.WriteFile(path, []byte(`{"type":"demo","v":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	w := &Watcher{authDir: authDir, lastAuthHashes: make(map[string]string)}
	w.SetConfig(&config.Config{AuthDir: authDir})
	// Known by an older version of its contents: the replace brought new ones.
	w.lastAuthHashes[w.normalizeAuthPath(path)] = "an older version"

	lines := func() []string {
		var said []string
		for _, entry := range hook.AllEntries() {
			if entry.Level == log.InfoLevel && strings.HasPrefix(entry.Message, "auth file ") {
				said = append(said, entry.Message)
			}
		}
		hook.Reset()
		return said
	}

	// Saved by a replace: the file is there with new contents once the remove is looked at.
	for _, op := range []fsnotify.Op{fsnotify.Remove, fsnotify.Rename} {
		w.lastRemoveTimes = nil
		w.lastAuthHashes[w.normalizeAuthPath(path)] = "an older version"
		w.handleEvent(fsnotify.Event{Name: path, Op: op})
		said := lines()
		want := "auth file replaced (" + op.String() + "): replaced.json, updating its credential"
		if len(said) != 1 || said[0] != want {
			t.Fatalf("a replace said %q, want %q", said, want)
		}
	}

	// Really removed: gone, and known.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	w.lastRemoveTimes = nil
	w.handleEvent(fsnotify.Event{Name: path, Op: fsnotify.Remove})
	said := lines()
	if want := "auth file removed (REMOVE): replaced.json, removing its credential"; len(said) != 1 || said[0] != want {
		t.Fatalf("a removal said %q, want %q", said, want)
	}
	if w.isKnownAuthFile(path) {
		t.Fatal("a removed file is still known")
	}
}
