package cliproxy

import (
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyre: a model lookup's 401 while the API refuses the credential's access token, which the
// router tries again, keeps the list as it was (round 4 of Anvil's convenience audit, major 2: it
// counted as no models); one of a sign-in that ended is an answer.
func TestDevyreALookupsRefusalDuringAnAPIRefusalIsNoAnswer(t *testing.T) {
	refused := &executor.DevyreModelListRefused{What: "claude account models: the list", Status: http.StatusUnauthorized}
	passing := &coreauth.Auth{
		ID: "claude-a@example.com.json", Provider: "claude", Status: coreauth.StatusError, Unavailable: true,
		NextRetryAfter: time.Now().Add(30 * time.Minute),
		Metadata:       map[string]any{"access_token": "devyre-test-access", "refresh_token": "devyre-test-refresh"},
		LastError:      &coreauth.Error{Code: "unauthorized", Message: "authentication_error", HTTPStatus: http.StatusUnauthorized},
	}
	if devyreDefinitiveRefusal(refused, passing, false) {
		t.Fatal("a lookup's 401 during an API refusal counted as no models")
	}
	ended := passing.Clone()
	ended.NextRetryAfter = time.Time{}
	ended.Metadata[coreauth.MetadataSignInEnded] = map[string]any{"reason": "revoked", "answer": "invalid_grant", "at": "2026-11-28T09:00:00Z"}
	if !devyreDefinitiveRefusal(refused, ended, false) {
		t.Fatal("a lookup's 401 of an ended sign-in is not its answer")
	}
	// An API key's 401 is its answer: nothing renews it.
	key := passing.Clone()
	key.Metadata = nil
	if !devyreDefinitiveRefusal(refused, key, false) {
		t.Fatal("a lookup's 401 of an API key is not its answer")
	}
}
