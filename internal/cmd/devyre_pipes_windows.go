//go:build windows

package cmd

// devyreIgnoreBrokenPipes: Windows sends no signal for a write to a broken pipe; it fails with an
// error the log drops.
func devyreIgnoreBrokenPipes() {}
