package cliproxy

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestDevyreTheNetworkIsBackWhenATokenEndpointTakesAConnection(t *testing.T) {
	claude := coreauth.RefreshRoute{Provider: "claude"}
	codex := coreauth.RefreshRoute{Provider: "codex"}
	cases := []struct {
		name   string
		proxy  string
		routes []coreauth.RefreshRoute
		want   []string
	}{
		{"no credential renewed: nothing to dial", "", nil, []string{}},
		{"Claude's accounts alone: Claude's endpoint alone", "", []coreauth.RefreshRoute{claude, claude}, []string{"platform.claude.com:443"}},
		{"ChatGPT's alone", "", []coreauth.RefreshRoute{codex}, []string{"auth.openai.com:443"}},
		{"both", "", []coreauth.RefreshRoute{codex, claude}, []string{"auth.openai.com:443", "platform.claude.com:443"}},
		{"a provider whose endpoint is not known adds nothing", "", []coreauth.RefreshRoute{{Provider: "gemini"}}, []string{}},
		{"the configured proxy in place of the endpoints", "http://127.0.0.1:8080", []coreauth.RefreshRoute{claude, codex}, []string{"127.0.0.1:8080"}},
		{"a socks proxy", "socks5://proxy.example", []coreauth.RefreshRoute{claude}, []string{"proxy.example:1080"}},
		{"direct is no proxy", "direct", []coreauth.RefreshRoute{claude}, []string{"platform.claude.com:443"}},
		{"a credential's own proxy", "", []coreauth.RefreshRoute{{Provider: "codex", ProxyURL: "https://own.example"}, claude}, []string{"own.example:443", "platform.claude.com:443"}},
		{"a credential going direct past the configured proxy", "http://127.0.0.1:8080", []coreauth.RefreshRoute{{Provider: "claude", ProxyURL: "direct"}, codex}, []string{"127.0.0.1:8080", "platform.claude.com:443"}},
		{"no proxy dialed for a provider with no account", "http://127.0.0.1:8080", []coreauth.RefreshRoute{{Provider: "gemini"}}, []string{}},
	}
	for _, each := range cases {
		if got := devyreNetworkTargets(each.proxy, each.routes); !reflect.DeepEqual(got, each.want) {
			t.Errorf("%s: targets = %v, want %v", each.name, got, each.want)
		}
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, errAccept := listener.Accept()
			if errAccept != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	dialer := &net.Dialer{}
	refuse := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no route to host") }
	if devyreNetworkAnswers(context.Background(), nil, refuse) {
		t.Fatal("nothing to dial reads as the network back")
	}
	if devyreNetworkAnswers(context.Background(), []string{"a:443"}, refuse) {
		t.Fatal("a refused dial reads as the network back")
	}
	if !devyreNetworkAnswers(context.Background(), []string{"a:443", listener.Addr().String()}, func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "a:443" {
			return nil, errors.New("no such host")
		}
		return dialer.DialContext(ctx, network, address)
	}) {
		t.Fatal("an answering address reads as no network")
	}
}
