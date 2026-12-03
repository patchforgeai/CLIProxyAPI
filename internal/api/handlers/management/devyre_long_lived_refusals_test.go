package management

import (
	"net/http"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// The attack on round 7's sign-ins, a minor: a four-week sign-in's refusal is kept for the account
// that came back alone, and a refusal with no account back is kept for the account the sign-in
// named, never for an account added: none forces four weeks on another account.
func TestDevyreARefusalIsKeptForTheAccountRefusedAlone(t *testing.T) {
	gin.SetMode(gin.TestMode)
	authDir := t.TempDir()
	handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	ada, zoe := devyreAccountKey("ada@example.com"), devyreAccountKey("zoe@example.com")
	refusal := &claude.LongLivedRefusal{Status: http.StatusForbidden}
	// A sign-in for ada brought zoe back, whose long life Claude refused.
	handler.devyreNoteSignInKind(&claude.ClaudeAuthBundle{TokenData: claude.ClaudeTokenData{Email: "zoe@example.com", LongLivedRefused: refusal}}, nil, ada)
	if _, refused := handler.devyreRefusals().within(zoe, time.Now()); !refused {
		t.Fatal("zoe's refusal is not kept")
	}
	if _, refused := handler.devyreRefusals().within(ada, time.Now()); refused {
		t.Fatal("zoe's refusal is kept for ada")
	}
	// Its code spent, no account back: the account named, or none.
	if !handler.devyreNoteSpentRefusal(*refusal, ada) {
		t.Fatal("a named account's spent refusal is not kept")
	}
	if handler.devyreNoteSpentRefusal(*refusal, devyreAnyAccount) {
		t.Fatal("an added account's spent refusal is kept")
	}
	if _, refused := handler.devyreRefusals().within(devyreAnyAccount, time.Now()); refused {
		t.Fatal("a refusal is kept for any account added")
	}
	// One kept under `*` before this (a router before it kept one) holds no account added.
	handler.devyreRefusals().note(*refusal, time.Now(), devyreAnyAccount)
	router := gin.New()
	router.GET("/v8/management/oauth/auth-url", handler.StartOAuthV8)
	if status, scope, _ := devyreAuthorizeScope(t, router, "provider=claude&long_lived=1"); status != http.StatusOK || scope != claude.LongLivedScope {
		t.Fatalf("an account added: %d %q, want a long-lived token asked for", status, scope)
	}
}

// The carry's first attack, a nit: a sign-in for ada asked for four weeks for ada's refusal kept,
// which brought zoe back, does not label zoe's four weeks with ada's refusal; ada's own does.
func TestDevyreAnotherAccountIsNotLabelledWithTheAskedOnesRefusal(t *testing.T) {
	handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, nil)
	ada := devyreAccountKey("ada@example.com")
	refusal := &claude.LongLivedRefusal{Status: http.StatusForbidden}
	zoe := &claude.ClaudeAuthBundle{TokenData: claude.ClaudeTokenData{Email: "zoe@example.com"}}
	handler.devyreNoteSignInKind(zoe, refusal, ada)
	if zoe.TokenData.LongLivedRefused != nil {
		t.Fatalf("zoe's four weeks labelled %+v, ada's refusal", zoe.TokenData.LongLivedRefused)
	}
	own := &claude.ClaudeAuthBundle{TokenData: claude.ClaudeTokenData{Email: "ada@example.com"}}
	handler.devyreNoteSignInKind(own, refusal, ada)
	if own.TokenData.LongLivedRefused != refusal {
		t.Fatal("ada's four weeks are not labelled with ada's refusal")
	}
}
