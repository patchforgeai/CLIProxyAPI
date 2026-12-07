//go:build !windows

package cmd

import (
	"os/signal"
	"syscall"
)

// devyreIgnoreBrokenPipes keeps a write to stdout or stderr whose reader is gone from ending the
// process: a router that outlives its supervisor (a planned stop's drain of the refreshes in
// flight, a crashed server's) logs to pipes nobody reads any more, and Go ends a program that
// writes to a broken pipe on fd 1 or 2 with SIGPIPE, mid-drain. Ignored, the write fails with
// EPIPE, which the log drops (round 15 of Anvil's convenience audit, A/B's F6).
func devyreIgnoreBrokenPipes() { signal.Ignore(syscall.SIGPIPE) }
