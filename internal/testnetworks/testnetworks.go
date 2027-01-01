// Package testnetworks holds the tests that open sockets on this computer's networks (mDNS, a
// WebRTC peer) to where nobody is asked about it.
//
// Windows Firewall asks the person, over whatever they are doing, about each program that first
// listens beyond loopback, by the program's path, and `go test` builds its programs into a new
// folder each run. So each run of these tests on a person's Windows computer asked again: one held
// its answers about 36 builds of live.test.exe and 34 of discovery.test.exe by 2027-01-01.
package testnetworks

import (
	"os"
	"runtime"
	"testing"
)

// Variable set to 1 runs these tests on Windows too, for one run of a test that needs it.
const Variable = "ANVIL_TEST_NETWORKS"

// Need skips a test that opens sockets on this computer's networks where that asks somebody.
func Need(t testing.TB) {
	t.Helper()
	if runtime.GOOS == "windows" && os.Getenv(Variable) != "1" {
		t.Skipf("opens sockets on this computer's networks, which Windows Firewall would ask about: %s=1 runs it", Variable)
	}
}
