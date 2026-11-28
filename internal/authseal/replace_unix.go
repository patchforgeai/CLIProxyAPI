//go:build !windows

package authseal

import (
	"errors"
	"os"
	"syscall"
)

// syncDir flushes the folder at dir, so a rename into it is on disk (fsync of the folder, as
// POSIX asks after a rename). A file system that cannot sync a folder (EINVAL, ENOTSUP: some
// network and FUSE mounts) is left as it is: the rename stands, as it did before.
func syncDir(dir string) error {
	folder, err := os.Open(dir)
	if err != nil {
		return err
	}
	errSync := folder.Sync()
	errClose := folder.Close()
	if errSync != nil && !errors.Is(errSync, syscall.EINVAL) && !errors.Is(errSync, syscall.ENOTSUP) {
		return errSync
	}
	return errClose
}
