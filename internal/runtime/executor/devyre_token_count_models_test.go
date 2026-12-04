package executor

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/tidwall/gjson"
)

// devyre: the count the carry's check and a revocation's proof ask is asked on the cheapest model
// the account lists now, never on a fixed one alone, and a 404 for that model asks another (round 9
// of Anvil's convenience audit, F5: on a fixed claude-haiku-4-5, a retired model would have read
// every check as unchecked and every removal as a token left). No request reaches a real host.

// devyreCountStore has the count's models come from lists: each credential's models as Anthropic
// listed them.
func devyreCountStore(t *testing.T, lists map[string][]claudeaccountmodels.Entry) {
	t.Helper()
	store := claudeaccountmodels.NewStore()
	for id, entries := range lists {
		store.Set(id, claudeaccountmodels.Learned{At: time.Now(), Entries: entries})
	}
	previous := devyreTokenCountStore
	devyreTokenCountStore = func() *claudeaccountmodels.Store { return store }
	t.Cleanup(func() { devyreTokenCountStore = previous })
}

// devyreCountsByModel answers each count by the model it names (answer), and keeps the models asked.
func devyreCountsByModel(asked *[]string, answer func(model string) int) context.Context {
	return context.WithValue(context.Background(), "cliproxy.roundtripper", roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		model := gjson.GetBytes(raw, "model").String()
		*asked = append(*asked, model)
		status := answer(model)
		body := `{"input_tokens":8}`
		switch status {
		case http.StatusNotFound:
			body = `{"type":"error","error":{"type":"not_found_error","message":"model: ` + model + `"}}`
		case http.StatusUnauthorized:
			body = `{"type":"error","error":{"type":"authentication_error","message":"OAuth token has been revoked. Please obtain a new token."}}`
		}
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	}))
}

func devyreEntry(id, created string) claudeaccountmodels.Entry {
	return claudeaccountmodels.Entry{ID: id, CreatedAt: created}
}

const devyreCountToken = "sk-ant-oat01-devyre-made-up-for-the-test"

func TestDevyreTheTokenCountAsksOnTheCheapestModelTheAccountLists(t *testing.T) {
	devyreCountStore(t, map[string][]claudeaccountmodels.Entry{
		"claude-ada@example.com.json": {
			devyreEntry("claude-opus-5-5", "2026-10-20T00:00:00Z"),
			devyreEntry("claude-fable-5-2", "2026-11-09T00:00:00Z"),
			devyreEntry("claude-sonnet-5", "2026-08-01T00:00:00Z"),
			devyreEntry("claude-haiku-4-5-20251001", "2025-10-01T00:00:00Z"),
			devyreEntry("claude-haiku-5-5", "2026-10-01T00:00:00Z"),
		},
		// Another account's list names a newer Haiku: the account's own list is what its token is
		// asked on.
		"claude-zoe@example.com.json": {devyreEntry("claude-haiku-6", "2026-11-30T00:00:00Z")},
	})
	// The cheapest family first (Haiku, Sonnet, Opus, then one whose price is not known), the newest of
	// a family first, at most four in all, the fixed model last.
	if got, want := devyreTokenCountModels("claude-ada@example.com.json"),
		[]string{"claude-haiku-5-5", "claude-haiku-4-5-20251001", "claude-sonnet-5", devyreTokenCountModel}; !reflect.DeepEqual(got, want) {
		t.Fatalf("models %v, want %v", got, want)
	}
	// No account named, or one with no list (removed, or not answered yet): every account's list.
	for _, account := range []string{"", "claude-gone@example.com.json"} {
		if got := devyreTokenCountModels(account); len(got) != 4 || got[0] != "claude-haiku-6" || got[3] != devyreTokenCountModel {
			t.Fatalf("%q: models %v, want every list's cheapest first, then the fixed one", account, got)
		}
	}

	var asked []string
	ctx := devyreCountsByModel(&asked, func(string) int { return http.StatusOK })
	cfg := &config.Config{}
	if status, ended := claudeauth.NewClaudeAuth(cfg).CountingFor("claude-ada@example.com.json").CheckLongLivedToken(ctx, devyreCountToken); status != http.StatusOK || ended != "" {
		t.Fatalf("check: %d %q, want 200", status, ended)
	}
	if !reflect.DeepEqual(asked, []string{"claude-haiku-5-5"}) {
		t.Fatalf("asked on %v, want the cheapest model the account lists alone", asked)
	}

	// No list at all: the fixed model.
	devyreCountStore(t, nil)
	asked = nil
	if status, _ := claudeauth.NewClaudeAuth(cfg).CountingFor("claude-ada@example.com.json").CheckLongLivedToken(ctx, devyreCountToken); status != http.StatusOK ||
		!reflect.DeepEqual(asked, []string{devyreTokenCountModel}) {
		t.Fatalf("%d on %v, want the fixed model", status, asked)
	}
}

// A model Anthropic no longer serves (a 404) is the model's answer, never the token's: the count
// asks the next one. Before, the check of a token that works read as unchecked (503 to the carry)
// once the fixed model was retired, and a revocation's proof as a token left.
func TestDevyreA404ForTheCountsModelAsksAnother(t *testing.T) {
	devyreCountStore(t, map[string][]claudeaccountmodels.Entry{
		"claude-ada@example.com.json": {
			devyreEntry("claude-sonnet-5", "2026-08-01T00:00:00Z"),
			devyreEntry("claude-haiku-5-5", "2026-10-01T00:00:00Z"),
		},
	})
	retired := map[string]bool{devyreTokenCountModel: true, "claude-haiku-5-5": true}
	var asked []string
	ctx := devyreCountsByModel(&asked, func(model string) int {
		if retired[model] {
			return http.StatusNotFound
		}
		return http.StatusOK
	})
	cfg := &config.Config{}
	check := func(account string) (int, tokenrefresh.Kind) {
		asked = nil
		return claudeauth.NewClaudeAuth(cfg).CountingFor(account).CheckLongLivedToken(ctx, devyreCountToken)
	}
	if status, ended := check("claude-ada@example.com.json"); status != http.StatusOK || ended != "" {
		t.Fatalf("check: %d %q on %v, want 200: the token works", status, ended, asked)
	}
	if !reflect.DeepEqual(asked, []string{"claude-haiku-5-5", "claude-sonnet-5"}) {
		t.Fatalf("asked on %v, want the cheapest, then the next after its 404", asked)
	}
	// The same where the account is not named: every account's list.
	if status, _ := check(""); status != http.StatusOK || len(asked) != 2 {
		t.Fatalf("no account named: %d on %v, want 200 on the next model", status, asked)
	}

	// Every model refused so: the last 404, after the listed ones and the fixed one.
	retired["claude-sonnet-5"] = true
	if status, _ := check("claude-ada@example.com.json"); status != http.StatusNotFound ||
		!reflect.DeepEqual(asked, []string{"claude-haiku-5-5", "claude-sonnet-5", devyreTokenCountModel}) {
		t.Fatalf("%d on %v, want 404 once each model was asked", status, asked)
	}

	// A refusal of the token is the token's: no other model is asked.
	ctx = devyreCountsByModel(&asked, func(string) int { return http.StatusUnauthorized })
	if status, ended := check("claude-ada@example.com.json"); status != http.StatusUnauthorized || ended != tokenrefresh.KindRevoked || len(asked) != 1 {
		t.Fatalf("%d %q on %v, want 401, revoked, on one model", status, ended, asked)
	}
}
