package watcher

import (
	"path/filepath"
	"runtime"

	log "github.com/sirupsen/logrus"
)

// devyreWatchConfigDir watches the config file's folder beside the file, on Linux and Windows. There
// a watch follows the file itself, not its name: a supervisor that replaces config.yaml by a rename,
// as the Anvil app writes it, took the watched file away with its first change, and no later one was
// read until the next start (on Linux not that one either). The folder's watch names each file put in
// it, so handleEvent sees config.yaml come. On macOS the file's own watch goes on over a rename.
// Upstream's dbe641f28 does this for every system, with symlinks and a changing auth dir.
func (w *Watcher) devyreWatchConfigDir() {
	if runtime.GOOS == "darwin" {
		return
	}
	dir := filepath.Dir(w.configPath)
	if errAdd := w.watcher.Add(dir); errAdd != nil {
		log.Warnf("failed to watch config directory %s; a config file replaced by a rename is read at the next start: %v", dir, errAdd)
	}
}
