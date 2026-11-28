//go:build !windows

package authseal

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSyncDirFlushesAFolderAndSaysWhenThereIsNone(t *testing.T) {
	dir := t.TempDir()
	if err := syncDir(dir); err != nil {
		t.Fatalf("syncDir(%s): %v", dir, err)
	}
	if err := syncDir(filepath.Join(dir, "gone")); !os.IsNotExist(err) {
		t.Fatalf("syncDir of a folder that is not there = %v, want not-exist", err)
	}
}

func TestReplaceFileLeavesOnlyTheReplacedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "claude-1a2b3c4d.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(path, []byte("new")); err != nil {
		t.Fatalf("replaceFile: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "new" {
		t.Fatalf("after the replace the file holds %q (%v), want %q", got, err, "new")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("the folder holds %d entries after the replace, want the file alone", len(entries))
	}
}
