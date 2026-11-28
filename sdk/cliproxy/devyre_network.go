package cliproxy

// devyre: the refresh loop's look at the network after a wake (sdk/cliproxy/auth/devyre_wake.go;
// devyre/README.md, "A refresh that failed in passing"). A connection the way out of a held
// refresh takes means the network is back: the refreshes held for it go out at once instead of
// after the whole wait. It dials only those ways: the token endpoint of each provider with a
// credential the loop renews, or the proxy such a credential's refreshes go through.

import (
	"context"
	"net"
	"net/url"
	"sort"
	"strings"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	codexauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyreTokenHosts are the token endpoints' addresses by provider: where a refresh goes.
var devyreTokenHosts = map[string]string{
	"claude": endpointAddress(claudeauth.RefreshTokenURL),
	"codex":  endpointAddress(codexauth.TokenURL),
}

func endpointAddress(endpoint string) string {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	return net.JoinHostPort(parsed.Hostname(), "443")
}

// devyreNetworkTargets are the addresses whose answer says the network is back for the refreshes
// that leave by routes: for each, the proxy it goes through (its credential's own, else the
// configured proxyURL), else its provider's token endpoint. One with no way known (a provider
// whose endpoint is not listed, going direct) adds nothing; with no route at all there is nothing
// to dial, and the wait is the whole wait, as with no look.
func devyreNetworkTargets(proxyURL string, routes []coreauth.RefreshRoute) []string {
	seen := make(map[string]struct{})
	for _, route := range routes {
		host := devyreTokenHosts[route.Provider]
		if host == "" {
			continue
		}
		proxy := strings.TrimSpace(route.ProxyURL)
		if proxy == "" {
			proxy = proxyURL
		}
		target := proxyAddress(proxy)
		if target == "" {
			target = host
		}
		seen[target] = struct{}{}
	}
	targets := make([]string, 0, len(seen))
	for target := range seen {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	return targets
}

func proxyAddress(proxyURL string) string {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" || strings.EqualFold(proxyURL, "direct") || strings.EqualFold(proxyURL, "none") {
		return ""
	}
	parsed, err := url.Parse(proxyURL)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	port := parsed.Port()
	if port == "" {
		switch strings.ToLower(parsed.Scheme) {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(parsed.Hostname(), port)
}

// devyreNetworkAnswers reports whether any of targets takes a connection before ctx ends.
func devyreNetworkAnswers(ctx context.Context, targets []string, dial func(context.Context, string, string) (net.Conn, error)) bool {
	answered := make(chan bool, len(targets))
	for _, target := range targets {
		go func() {
			conn, err := dial(ctx, "tcp", target)
			if err == nil {
				_ = conn.Close()
			}
			answered <- err == nil
		}()
	}
	for range targets {
		if <-answered {
			return true
		}
	}
	return false
}

// devyreLookAtTheNetwork gives the refresh loop its look at the network: at each look, the ways out
// of the credentials it renews then, with the configuration as it is then (a reload may set a
// proxy, a sign-in add a provider).
func (s *Service) devyreLookAtTheNetwork() {
	if s == nil || s.coreManager == nil {
		return
	}
	dialer := &net.Dialer{}
	manager := s.coreManager
	s.coreManager.SetNetworkProbe(func(ctx context.Context) bool {
		s.cfgMu.RLock()
		proxyURL := ""
		if s.cfg != nil {
			proxyURL = s.cfg.ProxyURL
		}
		s.cfgMu.RUnlock()
		targets := devyreNetworkTargets(proxyURL, manager.RefreshRoutes())
		return devyreNetworkAnswers(ctx, targets, dialer.DialContext)
	})
}
