package testnetworks

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// opensNetworks is how a test comes to a socket on this computer's networks: a WebRTC peer (on every
// interface, and mDNS's port besides), mDNS, or an address that is every interface's.
var opensNetworks = regexp.MustCompile(
	`\.NewPeerConnection\(|\bNewZeroconf(?:Advertiser|Browser)\(|\bListenMulticastUDP\(|` +
		`\bListen(?:Packet)?\([^()]*"(?:0\.0\.0\.0|\[::\])?:\w*"|` +
		`\bListen(?:UDP|TCP)\("\w+", (?:nil|&net\.(?:UDP|TCP)Addr\{\}|&net\.(?:UDP|TCP)Addr\{Port)|` +
		`\bIPv4zero\b|\bIPv6unspecified\b`)

// Every test that opens a socket on this computer's networks says so (Need), one an upstream merge
// brings too: a run of the tests on Windows asks nobody about them.
func TestTestsThatOpenNetworksSaySo(t *testing.T) {
	root := filepath.Join("..", "..")
	read := 0
	errWalk := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && (entry.Name() == ".git" || entry.Name() == "testdata") {
			return filepath.SkipDir
		}
		if entry.IsDir() || !strings.HasSuffix(path, "_test.go") || filepath.Base(path) == "testnetworks_test.go" {
			return nil
		}
		source, errRead := os.ReadFile(path)
		if errRead != nil {
			return errRead
		}
		read++
		for _, test := range opening(string(source)) {
			t.Errorf("%s: %s opens a socket on this computer's networks without testnetworks.Need(t)", path, test)
		}
		return nil
	})
	if errWalk != nil {
		t.Fatal(errWalk)
	}
	if read < 100 {
		t.Fatalf("read %d test files: the walk does not start at the module", read)
	}
}

// opening is the names of the functions in source that open the networks and do not say so.
func opening(source string) []string {
	var names []string
	for _, function := range strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\nfunc ")[1:] {
		if opensNetworks.MatchString(function) && !strings.Contains(function, "testnetworks.Need(") {
			name, _, _ := strings.Cut(function, "(")
			names = append(names, name)
		}
	}
	return names
}

func TestOpeningFindsEachWayToTheNetworks(t *testing.T) {
	for _, line := range []string{
		`net.Listen("tcp", ":0")`, `net.Listen("tcp", "0.0.0.0:8317")`, `net.ListenPacket("udp", "[::]:0")`,
		`net.ListenUDP("udp4", nil)`, `net.ListenUDP("udp4", &net.UDPAddr{})`, `net.ListenTCP("tcp", &net.TCPAddr{Port: 80})`,
		`net.ListenMulticastUDP("udp4", nil, group)`, `api.NewPeerConnection(configuration)`, `NewZeroconfAdvertiser()`,
	} {
		if got := opening("package x\n\nfunc TestIt(t *testing.T) {\n\t" + line + "\n}\n"); len(got) != 1 || got[0] != "TestIt" {
			t.Errorf("%s: found in %v", line, got)
		}
		if got := opening("package x\n\nfunc TestIt(t *testing.T) {\n\ttestnetworks.Need(t)\n\t" + line + "\n}\n"); len(got) != 0 {
			t.Errorf("%s: found though the test says so", line)
		}
	}
	for _, line := range []string{`net.Listen("tcp", "127.0.0.1:0")`, `net.ListenUDP("udp4", &net.UDPAddr{IP: loopback})`, `httptest.NewServer(handler)`} {
		if got := opening("package x\n\nfunc TestIt(t *testing.T) {\n\t" + line + "\n}\n"); len(got) != 0 {
			t.Errorf("%s: found, which is on this computer alone", line)
		}
	}
}
