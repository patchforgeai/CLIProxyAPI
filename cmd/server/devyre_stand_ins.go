//go:build devyre_standins

package main

// devyre: a router built for Anvil's seam tests (`scripts/build-router.ts --stand-ins`), never
// shipped (devyre/README.md, "A build for tests"). As it starts:
//
//   - every request through http.DefaultTransport, the uTLS client, the Anthropic client and the
//     api-call goes to the stand-in whose origin the test wrote in its writable folder, whatever
//     host it names, one to this computer excepted (internal/standin);
//   - no name resolves through DNS: Go's resolver dials no server, so only the hosts file answers;
//   - no proxy is taken from the environment, and the model catalogs are the embedded ones
//     (-local-model).
//
// What these leave: a client that builds its own transport, asked for a numeric address or for a
// name the hosts file maps to another computer, would still reach it.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/standin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
)

func init() {
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("a router built for tests resolves no name through DNS")
		},
	}
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"} {
		_ = os.Unsetenv(name)
	}
	standin.Use(func() (*url.URL, error) { return standin.ReadOrigin(util.WritablePath()) })
	// The clients that take the default transport (the ChatGPT refresh, the registry's updaters).
	http.DefaultTransport = standin.Transport(http.DefaultTransport)
	// A test binary of this package parses its own flags.
	if !testing.Testing() {
		os.Args = append(os.Args, "-local-model")
	}
}
