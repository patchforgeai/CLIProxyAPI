//go:build devyre_standins

package main

// devyre: a router built for Anvil's seam tests (`scripts/build-router.ts --stand-ins`), never
// shipped: nothing it asks reaches a real host. No name resolves (a host in /etc/hosts alone, which
// is this computer), no proxy is taken from the environment, its model catalogs are the embedded
// ones (-local-model), and what it asks of a provider's hosts goes to the stand-in whose origin the
// test wrote in its writable folder (internal/standin).

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/standin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
)

func init() {
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("a router built for tests resolves no name")
		},
	}
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"} {
		_ = os.Unsetenv(name)
	}
	standin.Use(func() (*url.URL, error) { return standin.ReadOrigin(util.WritablePath()) })
	os.Args = append(os.Args, "-local-model")
}
