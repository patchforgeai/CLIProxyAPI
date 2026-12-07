//go:build !windows

package cmd

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The helper process of TestARouterOutlivesItsSupervisorsPipes: it ignores broken pipes as a
// lifeline router does, waits for its supervisor's word on stdin, then writes to stdout, whose
// reader is gone by then, and says it lived through it in the file it is given.
func TestDevyrePipesHelper(t *testing.T) {
	if os.Getenv("DEVYRE_PIPES_HELPER") != "1" {
		t.Skip("the helper process of TestARouterOutlivesItsSupervisorsPipes")
	}
	if os.Getenv("DEVYRE_PIPES_IGNORE") == "1" {
		devyreIgnoreBrokenPipes()
	}
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	for i := 0; i < 50; i++ {
		fmt.Fprintf(os.Stdout, "a log line nobody reads %d\n", i)
		time.Sleep(time.Millisecond)
	}
	_ = os.WriteFile(os.Getenv("DEVYRE_PIPES_DONE"), []byte("lived"), 0o600)
}

// Round 15 of Anvil's convenience audit, A/B's F6: a router left to drain its refreshes after its
// server's planned stop logs to pipes nobody reads any more, and Go ends a program writing to a
// broken pipe on stdout with SIGPIPE. Under the lifeline it ignores them and lives on.
func TestARouterOutlivesItsSupervisorsPipes(t *testing.T) {
	for _, ignore := range []bool{true, false} {
		done := filepath.Join(t.TempDir(), "done")
		cmd := exec.Command(os.Args[0], "-test.run=^TestDevyrePipesHelper$")
		cmd.Env = append(os.Environ(), "DEVYRE_PIPES_HELPER=1", "DEVYRE_PIPES_DONE="+done)
		if ignore {
			cmd.Env = append(cmd.Env, "DEVYRE_PIPES_IGNORE=1")
		}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		// The supervisor goes: nobody reads the router's stdout any more.
		_ = stdout.Close()
		_, _ = stdin.Write([]byte("go\n"))
		_ = cmd.Wait()
		_, errDone := os.Stat(done)
		if lived := errDone == nil; lived != ignore {
			t.Fatalf("ignoring broken pipes %t: lived through them %t", ignore, lived)
		}
	}
}
