package claude

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// devyre: the carry's check and a revocation's proof name the credential whose account the token
// is of, so the count is asked on a model that account lists now (runtime/executor
// devyre_token_count.go; round 9 of Anvil's convenience audit, F5). No request reaches a real host.
func TestDevyreTheCheckAndARevocationsProofCountForTheirAccount(t *testing.T) {
	var counted []string
	previous := tokenCount
	RegisterTokenCount(func(_ context.Context, _ *config.Config, _, account, _ string) (int, string) {
		counted = append(counted, account)
		if len(counted) > 1 {
			return http.StatusUnauthorized, ""
		}
		return http.StatusOK, ""
	})
	t.Cleanup(func() { RegisterTokenCount(previous) })
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != RevokeURL {
			t.Fatalf("unexpected %s %s", req.Method, req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: req}, nil
	})}}
	auth.CountingFor(" claude-ada@example.com.json ")

	if got := auth.RevokeLongLivedToken(context.Background(), "idx", "devyre-test-long-lived", "devyre-test-grant"); got != RevokeEnded {
		t.Fatalf("revocation: %v, want ended", got)
	}
	if want := []string{"claude-ada@example.com.json", "claude-ada@example.com.json"}; !reflect.DeepEqual(counted, want) {
		t.Fatalf("the proof counted for %v, want its account before and after", counted)
	}
	counted = nil
	auth.CheckLongLivedToken(context.Background(), "devyre-test-carried")
	if !reflect.DeepEqual(counted, []string{"claude-ada@example.com.json"}) {
		t.Fatalf("the check counted for %v, want its account", counted)
	}
	// None named: every account's list (the count's own choice).
	counted = nil
	(&ClaudeAuth{}).CheckLongLivedToken(context.Background(), "devyre-test-carried")
	if !reflect.DeepEqual(counted, []string{""}) {
		t.Fatalf("counted for %v, want no account named", counted)
	}
}
