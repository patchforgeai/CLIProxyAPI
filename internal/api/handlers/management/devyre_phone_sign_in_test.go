package management

import (
	"net/http"
	"testing"
)

// devyre: a sign-in no loopback listener of this computer can catch (a phone signing in for it):
// Claude's own code page, whose code the caller hands on. Round 4 of Anvil's convenience audit,
// F4: the phone pasted the address of a page that failed to load.

func TestDevyreClaudeSignsInOnItsOwnCodePage(t *testing.T) {
	router, _ := devyreOAuthRouter(t)
	status, redirect, _ := devyreOAuthStart(t, router, "provider=claude&manual_redirect=1")
	if status != http.StatusOK || redirect != "https://platform.claude.com/oauth/code/callback" {
		t.Fatalf("manual_redirect: %d %q, want Claude's code page", status, redirect)
	}
	for _, query := range []string{
		"provider=claude&manual_redirect=yes",
		"provider=claude&manual_redirect=1&redirect_port=51234",
	} {
		if status, _, _ := devyreOAuthStart(t, router, query); status != http.StatusBadRequest {
			t.Fatalf("%s: %d, want 400", query, status)
		}
	}
}

// A Codex start takes no device flow: ChatGPT's device code needs a setting the person may not
// have (devyre/README.md, "Where no loopback redirect is caught").
func TestDevyreCodexStartsAsBeforeWithAFlowAsked(t *testing.T) {
	router, _ := devyreOAuthRouter(t)
	status, redirect, _ := devyreOAuthStart(t, router, "provider=codex&flow=device")
	if status != http.StatusOK || redirect != "http://localhost:1455/auth/callback" {
		t.Fatalf("flow=device: %d %q, want Codex's usual sign-in", status, redirect)
	}
}
