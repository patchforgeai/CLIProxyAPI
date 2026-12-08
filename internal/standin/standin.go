// Package standin sends what a router built for tests asks of a provider's hosts to a stand-in on
// this computer instead (devyre/README.md, "A build for tests"): Anvil's seam tests run the router
// against a fake token endpoint and a fake API, and nothing reaches a real host. Only a build made
// with the devyre_standins tag uses one (cmd/server/devyre_stand_ins.go, built by Anvil's
// `scripts/build-router.ts --stand-ins`, never shipped); in every other build Transport hands back
// the transport it is given, and nothing changes.
package standin

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Header names the host a request was meant for, on a request sent to the stand-in instead.
const Header = "X-Devyre-Stand-In-Host"

// OriginFile is the file in the router's writable folder (WRITABLE_PATH) where a test writes the
// stand-in's origin, http://127.0.0.1:<port>.
const OriginFile = "devyre-stand-in"

// wrap is set once, by a build for tests as it starts, before anything asks for a transport.
var wrap func(http.RoundTripper) http.RoundTripper

// Transport is rt, or, in a build for tests that uses a stand-in, rt with every request to a host
// other than this computer sent to the stand-in instead.
func Transport(rt http.RoundTripper) http.RoundTripper {
	if wrap == nil {
		return rt
	}
	return wrap(rt)
}

// Use sends every request a Transport would send to another computer to the origin `origin` names
// at that moment. A build for tests alone calls it, as it starts.
func Use(origin func() (*url.URL, error)) {
	wrap = func(rt http.RoundTripper) http.RoundTripper {
		return &standIn{origin: origin, here: rt}
	}
}

// ReadOrigin reads the stand-in's origin from OriginFile in dir: one on this computer, never
// another host.
func ReadOrigin(dir string) (*url.URL, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("no writable folder to read the stand-in's origin from")
	}
	data, errRead := os.ReadFile(filepath.Join(dir, OriginFile))
	if errRead != nil {
		return nil, fmt.Errorf("no stand-in's origin: %w", errRead)
	}
	origin, errParse := url.Parse(strings.TrimSpace(string(data)))
	if errParse != nil || origin.Scheme != "http" || origin.Host == "" {
		return nil, errors.New("the stand-in's origin is no http://host:port")
	}
	if !Loopback(origin.Hostname()) {
		return nil, errors.New("the stand-in's origin is not on this computer")
	}
	return origin, nil
}

// Loopback reports whether host names this computer.
func Loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// standIn sends a request for this computer through the transport it wraps, and any other to the
// stand-in, plainly: its path and query kept, the host it was meant for in Header.
type standIn struct {
	origin func() (*url.URL, error)
	here   http.RoundTripper
}

// direct reaches the stand-in: never through a proxy.
var direct http.RoundTripper = &http.Transport{Proxy: nil}

func (s *standIn) RoundTrip(req *http.Request) (*http.Response, error) {
	if Loopback(req.URL.Hostname()) {
		here := s.here
		if here == nil {
			here = http.DefaultTransport
		}
		return here.RoundTrip(req)
	}
	origin, errOrigin := s.origin()
	if errOrigin != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, fmt.Errorf("stand-in for %s: %w", req.URL.Hostname(), errOrigin)
	}
	sent := req.Clone(req.Context())
	sent.URL.Scheme = origin.Scheme
	sent.URL.Host = origin.Host
	sent.Host = ""
	sent.Header.Set(Header, req.URL.Hostname())
	return direct.RoundTrip(sent)
}
