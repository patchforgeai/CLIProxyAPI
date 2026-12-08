//go:build devyre_standins

package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/standin"
)

// The build for tests sends what a client of the default transport asks of another host to the
// stand-in: the ChatGPT refresh and the registry's updaters take no hooked client (the review of
// round 16 of Anvil's convenience audit).
func TestTheBuildForTestsSendsTheDefaultTransportToTheStandIn(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	stand := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get(standin.Header)+" "+r.URL.Path)
		mu.Unlock()
		_, _ = io.WriteString(w, "stand-in")
	}))
	t.Cleanup(stand.Close)
	dir := t.TempDir()
	if errWrite := os.WriteFile(filepath.Join(dir, standin.OriginFile), []byte(stand.URL), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	t.Setenv("WRITABLE_PATH", dir)

	resp, errGet := (&http.Client{}).Get("https://auth.openai.com/oauth/token")
	if errGet != nil {
		t.Fatalf("the default transport did not reach the stand-in: %v", errGet)
	}
	_ = resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != "auth.openai.com /oauth/token" {
		t.Fatalf("the stand-in saw %q", seen)
	}
}

// No name resolves through DNS; the hosts file still answers for this computer.
func TestTheBuildForTestsResolvesNoName(t *testing.T) {
	if _, errLookup := net.DefaultResolver.LookupHost(context.Background(), "api.anthropic.com"); errLookup == nil {
		t.Fatal("api.anthropic.com resolved")
	}
	if _, errLookup := net.DefaultResolver.LookupHost(context.Background(), "localhost"); errLookup != nil {
		t.Fatalf("localhost: %v", errLookup)
	}
}
