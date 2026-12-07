package management

import (
	"net/http"
	"net/http/httptest"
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

// Anvil's round 15 of the convenience audit, A/B's F1: once Claude refused the long life to a
// sign-in of a sequence with its code spent, its other sign-ins say so at their start
// (`long_life_refused`): each asks for four weeks at once, a login's scope, with or without
// `long_lived`, its why a refusal of now for the account asked for alone, never kept in the file
// that holds the account's next sign-ins here. The account's own refusal within the day is the why
// instead, with Claude's words.
func TestDevyreASequencesRefusalAsksItsOtherSignInsForFourWeeks(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, nil)
	router := gin.New()
	router.GET("/v8/management/oauth/auth-url", handler.StartOAuthV8)
	kai := devyreAccountKey("kai@example.com")
	for _, query := range []string{
		"provider=claude&long_life_refused=1&for_account=" + kai,
		"provider=claude&long_lived=1&long_life_refused=true&for_account=" + kai,
		"provider=claude&long_life_refused=1",
	} {
		if status, scope, _ := devyreAuthorizeScope(t, router, query); status != http.StatusOK || scope != claude.ClaudeOAuthScope {
			t.Fatalf("%s: %d %q, want four weeks: a login's scope", query, status, scope)
		}
	}
	if status, _, _ := devyreAuthorizeScope(t, router, "provider=claude&long_life_refused=yes"); status != http.StatusBadRequest {
		t.Fatalf("long_life_refused=yes: %d, want 400", status)
	}
	if _, refused := handler.devyreRefusals().within(kai, time.Now()); refused {
		t.Fatal("the sequence's word is kept for kai's next sign-ins here")
	}
	if status, scope, _ := devyreAuthorizeScope(t, router, "provider=claude&long_lived=1&for_account="+kai); status != http.StatusOK || scope != claude.LongLivedScope {
		t.Fatalf("kai's next sign-in: %d %q, want a long-lived token asked for", status, scope)
	}

	kind := func(query string) (bool, *claude.LongLivedRefusal, string) {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/?"+query, nil)
		longLived, why, account, ok := handler.devyreClaudeSignInKind(c)
		if !ok {
			t.Fatalf("%s: answered %d", query, w.Code)
		}
		return longLived, why, account
	}
	longLived, why, account := kind("long_lived=1&long_life_refused=1&for_account=" + kai)
	if longLived || why == nil || account != kai {
		t.Fatalf("kind: long-lived %v, why %+v, account %q; want four weeks with a why, for kai", longLived, why, account)
	}
	if at, errParse := time.Parse(time.RFC3339, why.At); errParse != nil || time.Since(at) > time.Minute {
		t.Fatalf("why at %q, want now", why.At)
	}
	// Kept as why where kai came back, never where another account did.
	came := &claude.ClaudeAuthBundle{TokenData: claude.ClaudeTokenData{Email: "kai@example.com"}}
	handler.devyreNoteSignInKind(came, why, account)
	if came.TokenData.LongLivedRefused != why {
		t.Fatalf("kai's four weeks labelled %+v, want the sequence's refusal", came.TokenData.LongLivedRefused)
	}
	zoe := &claude.ClaudeAuthBundle{TokenData: claude.ClaudeTokenData{Email: "zoe@example.com"}}
	handler.devyreNoteSignInKind(zoe, why, account)
	if zoe.TokenData.LongLivedRefused != nil {
		t.Fatalf("zoe's four weeks labelled %+v", zoe.TokenData.LongLivedRefused)
	}
	// Without the word, a long-lived token as before.
	if longLived, why, _ = kind("long_lived=1&for_account=" + kai); !longLived || why != nil {
		t.Fatalf("without the word: long-lived %v, why %+v", longLived, why)
	}
	// Kai's own refusal within the day: its words are the why.
	handler.devyreRefusals().note(claude.LongLivedRefusal{Status: http.StatusBadRequest, Answer: "invalid_request"}, time.Now(), kai)
	if _, why, _ = kind("long_life_refused=1&for_account=" + kai); why == nil || why.Answer != "invalid_request" {
		t.Fatalf("with kai's own refusal kept: why %+v, want Claude's words", why)
	}
}
