package cliproxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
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
	if devyreDefinitiveRefusal(refused, passing, false, false) {
		t.Fatal("a lookup's 401 during an API refusal counted as no models")
	}
	ended := passing.Clone()
	ended.NextRetryAfter = time.Time{}
	ended.Metadata[coreauth.MetadataSignInEnded] = map[string]any{"reason": "revoked", "answer": "invalid_grant", "at": "2026-11-28T09:00:00Z"}
	if !devyreDefinitiveRefusal(refused, ended, false, false) {
		t.Fatal("a lookup's 401 of an ended sign-in is not its answer")
	}
	// An API key's 401 is its answer: nothing renews it.
	key := passing.Clone()
	key.Metadata = nil
	if !devyreDefinitiveRefusal(refused, key, false, false) {
		t.Fatal("a lookup's 401 of an API key is not its answer")
	}
}

// Round 12 of Anvil's convenience audit, A/B's F2: one rule for both learners. A list refused for
// the credential (401 alike with 403) is an answer with no models of its own once its reads are
// held, its token's scope reaches no reads, a request through it has worked in this launch, or
// every lookup since its first was refused across the backstop; a passing failure never is.
func TestDevyreADefinitiveRefusalIsOneRuleFor401And403(t *testing.T) {
	plain := &coreauth.Auth{ID: "claude-a.json", Provider: "claude", Metadata: map[string]any{
		"access_token": "devyre-test-access", "refresh_token": "devyre-test-refresh",
	}}
	served := plain.Clone()
	served.Success = 1
	inferenceOnly := plain.Clone()
	inferenceOnly.Metadata = map[string]any{"access_token": "devyre-test-access", coreauth.MetadataLongLived: true}
	codexScoped := inferenceOnly.Clone()
	codexScoped.Provider = "codex"
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		refused := &executor.DevyreModelListRefused{What: "account models: the list", Status: status}
		for _, tc := range []struct {
			name           string
			auth           *coreauth.Auth
			held, backstop bool
			answer         bool
		}{
			{"first refusal", plain, false, false, false},
			{"its reads held", plain, true, false, true},
			{"a request through it worked", served, false, false, true},
			{"refused across the backstop", plain, false, true, true},
			{"an inference-only token", inferenceOnly, false, false, true},
			{"no Claude token's scope says so", codexScoped, false, false, false},
		} {
			if got := devyreDefinitiveRefusal(refused, tc.auth, tc.held, tc.backstop); got != tc.answer {
				t.Errorf("%d, %s: answer %v, want %v", status, tc.name, got, tc.answer)
			}
		}
	}
	// A lookup that waited with its held reads asked nothing, and is an answer too.
	if !devyreDefinitiveRefusal(&devyreReadsHeld{Until: time.Now().Add(time.Minute)}, plain, true, false) {
		t.Error("a lookup that waits with its held reads is no answer")
	}
	// A passing failure is no answer, whatever the credential did.
	for _, passing := range []error{
		&executor.DevyreModelListRefused{What: "account models: the list", Status: http.StatusTooManyRequests},
		&executor.DevyreModelListRefused{What: "account models: the list", Status: http.StatusBadGateway},
		errors.New("account models: dial tcp: no such host"),
	} {
		if devyreDefinitiveRefusal(passing, served, false, true) {
			t.Errorf("%v: a passing failure counted as an answer", passing)
		}
	}
}

// Both learners follow the rule alike: a list refused 401 or 403 stays pending at first, and is
// answered (its catalog standing, no models of its own) once a request through the credential has
// worked, or once every lookup since its first was refused across the backstop.
func TestDevyreModels_BothLearnersAnswerARefusedListAlike(t *testing.T) {
	type world struct {
		look     func()
		pending  func() bool
		answered func() bool
		serve    func()
		advance  func(time.Duration)
		gap      time.Duration
	}
	claude := func(t *testing.T, status int) world {
		f := newFakeClaudeModels("claude-a.json")
		f.fail["claude-a.json"] = fmt.Errorf("claude account models: %w", &executor.DevyreModelListRefused{What: "claude account models: the list", Status: status})
		l := f.learner()
		return world{
			look: func() {
				l.Ensure(context.Background())
				idleClaude(t, l)
			},
			pending: func() bool { pending, _ := l.Pending(); return pending },
			answered: func() bool {
				learned, ok := l.store.Get("claude-a.json")
				return ok && len(learned.Entries) == 0 && l.listRefused("claude-a.json")
			},
			serve: func() {
				f.mu.Lock()
				f.credentials[0].Success = 1
				f.mu.Unlock()
			},
			advance: f.advance,
			gap:     devyreClaudeModelsPendingGap,
		}
	}
	codex := func(t *testing.T, status int) world {
		f := newFakeCodexModels("codex-a.json")
		f.fail["codex-a.json"] = &executor.DevyreModelListRefused{What: "codex account models: the catalog", Status: status}
		l := f.learner()
		return world{
			look: func() {
				l.Ensure(context.Background(), "0.172.0")
				idle(t, l)
			},
			pending: func() bool { pending, _ := l.Pending("0.172.0"); return pending },
			answered: func() bool {
				learned, ok := l.store.Get("codex-a.json")
				return ok && len(learned.Entries) == 0
			},
			serve: func() {
				f.mu.Lock()
				f.credentials[0].Success = 1
				f.mu.Unlock()
			},
			advance: f.advance,
			gap:     devyreCodexModelsPendingGap,
		}
	}
	for name, newWorld := range map[string]func(*testing.T, int) world{"claude": claude, "codex": codex} {
		for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
			// A request through it worked: its next lookup's refusal is its answer.
			w := newWorld(t, status)
			w.look()
			if !w.pending() {
				t.Fatalf("%s %d: answered at the first refusal of a credential that served nothing", name, status)
			}
			w.serve()
			w.advance(w.gap)
			w.look()
			if w.pending() || !w.answered() {
				t.Fatalf("%s %d: a credential that served stays pending (answered %v)", name, status, w.answered())
			}
			// Refused from the first lookup on, across the backstop: answered, so no credential
			// stays pending for a whole launch.
			w = newWorld(t, status)
			for elapsed := time.Duration(0); elapsed <= handlers.ModelsKnownBackstop; elapsed += w.gap {
				w.look()
				w.advance(w.gap)
			}
			w.look()
			if w.pending() || !w.answered() {
				t.Fatalf("%s %d: refused across the backstop and still pending (answered %v)", name, status, w.answered())
			}
		}
	}
}

// The review of round 12's F2: a lookup's 401 on a token that ran out says nothing, however long
// the token endpoint keeps failing to renew it (a 5xx or a 429 for over the backstop at a start):
// never counted toward the backstop, nor an answer for a credential that served before. A token
// that ran out while its sign-in ended is still one.
func TestDevyreModels_ARefusalOfATokenThatRanOutSaysNothing(t *testing.T) {
	ranOut := map[string]any{
		"access_token":  "devyre-test-old-access",
		"refresh_token": "devyre-test-refresh",
		"expired":       time.Unix(1_800_000_000, 0).Add(-time.Hour).UTC().Format(time.RFC3339),
	}
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		f := newFakeClaudeModels("claude-a.json")
		f.credentials[0].Metadata = ranOut
		f.credentials[0].Success = 2
		f.fail["claude-a.json"] = fmt.Errorf("claude account models: %w", &executor.DevyreModelListRefused{What: "claude account models: the list", Status: status})
		l := f.learner()
		for elapsed := time.Duration(0); elapsed <= 2*handlers.ModelsKnownBackstop; elapsed += devyreClaudeModelsPendingGap {
			l.Ensure(context.Background())
			idleClaude(t, l)
			f.advance(devyreClaudeModelsPendingGap)
		}
		if pending, _ := l.Pending(); !pending {
			t.Fatalf("%d: a token that ran out, its renewal failing past the backstop, counted as the list's answer", status)
		}
		// Renewed, and refused still from then on: its refusals count from there.
		f.mu.Lock()
		f.credentials[0].Metadata = map[string]any{
			"access_token":  "devyre-test-new-access",
			"refresh_token": "devyre-test-refresh",
			"expired":       f.now.Add(8 * time.Hour).UTC().Format(time.RFC3339),
		}
		f.mu.Unlock()
		l.Ensure(context.Background())
		idleClaude(t, l)
		if pending, _ := l.Pending(); pending {
			t.Fatalf("%d: renewed and refused, a credential that served is still pending", status)
		}
	}
	// Signed out, a token that ran out answers.
	f := newFakeClaudeModels("claude-a.json")
	f.credentials[0].Metadata = ranOut
	f.credentials[0].LastError = &coreauth.Error{Code: "unauthorized", Message: "signed out", HTTPStatus: 401}
	f.fail["claude-a.json"] = &executor.DevyreModelListRefused{What: "claude account models: the list", Status: http.StatusUnauthorized}
	l := f.learner()
	l.Ensure(context.Background())
	if pending, _ := l.Pending(); pending {
		t.Fatal("a signed-out credential's refusal is no answer")
	}
	// Codex's learner alike.
	c := newFakeCodexModels("codex-a.json")
	c.credentials[0].Metadata = ranOut
	c.fail["codex-a.json"] = &executor.DevyreModelListRefused{What: "codex account models: the catalog", Status: http.StatusUnauthorized}
	cl := c.learner()
	for elapsed := time.Duration(0); elapsed <= 2*handlers.ModelsKnownBackstop; elapsed += devyreCodexModelsPendingGap {
		cl.Ensure(context.Background(), "0.172.0")
		idle(t, cl)
		c.advance(devyreCodexModelsPendingGap)
	}
	if pending, _ := cl.Pending("0.172.0"); !pending {
		t.Fatal("codex: a token that ran out counted as the catalog's answer across the backstop")
	}
}
