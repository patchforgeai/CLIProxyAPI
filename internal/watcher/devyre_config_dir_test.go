package watcher

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// A config file replaced by a rename, as the Anvil app writes it, is read each time, not the first
// time alone.
func TestDevyreAConfigFileReplacedByARenameIsReadEachTime(t *testing.T) {
	dir := t.TempDir()
	authDir := filepath.Join(dir, "auths")
	if errMkdir := os.Mkdir(authDir, 0o700); errMkdir != nil {
		t.Fatal(errMkdir)
	}
	configPath := filepath.Join(dir, "config.yaml")
	put := func(port int) {
		t.Helper()
		next := filepath.Join(dir, ".config.yaml.next")
		if errWrite := os.WriteFile(next, []byte(fmt.Sprintf("port: %d\nauth-dir: %q\n", port, authDir)), 0o600); errWrite != nil {
			t.Fatal(errWrite)
		}
		if errRename := os.Rename(next, configPath); errRename != nil {
			t.Fatal(errRename)
		}
	}
	put(8000)
	ports := make(chan int, 16)
	w, errNew := NewWatcher(configPath, authDir, func(cfg *config.Config) { ports <- cfg.Port })
	if errNew != nil {
		t.Fatal(errNew)
	}
	t.Cleanup(func() { _ = w.Stop() })
	w.SetConfig(&config.Config{Port: 8000, AuthDir: authDir})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if errStart := w.Start(ctx); errStart != nil {
		t.Fatal(errStart)
	}
	for want := 8001; want <= 8003; want++ {
		put(want)
		deadline := time.After(5 * time.Second)
		for got := 0; got != want; {
			select {
			case got = <-ports:
			case <-deadline:
				t.Fatalf("the config with port %d was not read", want)
			}
		}
	}
}
