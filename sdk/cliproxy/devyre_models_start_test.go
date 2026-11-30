package cliproxy

import (
	"context"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
)

// Anvil's round 3 audit (F1): on 2026-11-30 11:47:53Z the router answered a model list that lacked
// every Claude model and said it was known (.915), logged that the accounts listed no Claude models
// yet (.968), and only then registered them; a request in between was refused as unknown. A
// restart whose registration is slow keeps the lists not known, and a model the accounts may
// serve passing, from the port's opening until its accounts have answered.
func TestDevyreStartAccountModels_TheListsStayNotKnownThroughASlowStart(t *testing.T) {
	t.Cleanup(func() {
		claudeaccountmodels.SetLearner(nil)
		handlers.DevyreAccountsModelsStarted()
	})
	claudeaccountmodels.SetLearner(nil)

	// The port opens: nothing is registered, no lookup has started.
	handlers.DevyreAccountsModelsStarting()
	if pending, _ := handlers.ModelsPending("claude-opus-5-5"); !pending {
		t.Fatal("before the lookups start, a Claude model is pending")
	}

	// The registration is slow: the learner comes, its lookup held.
	f := newFakeClaudeModels("claude-a.json")
	f.gate = make(chan struct{})
	l := f.learner()
	claudeaccountmodels.SetLearner(l)
	go l.Ensure(context.Background())
	handlers.DevyreAccountsModelsStarted()
	if pending, _ := handlers.ModelsPending("claude-opus-5-5"); !pending {
		t.Fatal("the lookup started and has not answered: still pending")
	}
	if value := handlers.ModelsKnownValue(true); value != "false" {
		t.Fatalf("the list says %q, want not known", value)
	}

	// Anthropic answers: the list is known.
	for deadline := time.Now().Add(5 * time.Second); ; {
		f.mu.Lock()
		asked := len(f.fetched) > 0
		f.mu.Unlock()
		if asked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the lookup never asked")
		}
		time.Sleep(time.Millisecond)
	}
	close(f.gate)
	idleClaude(t, l)
	if pending, _ := handlers.ModelsPending("claude-opus-5-5"); pending {
		t.Fatal("every credential answered: known")
	}
}

// The service's start of the learners says the accounts' models started, whatever it found.
func TestDevyreStartAccountModels_SaysTheAccountsModelsStarted(t *testing.T) {
	t.Cleanup(handlers.DevyreAccountsModelsStarted)
	claudeaccountmodels.SetLearner(nil)
	handlers.DevyreAccountsModelsStarting()
	(&Service{}).devyreStartAccountModels()
	if pending, _ := handlers.ModelsPending("claude-opus-5-5"); pending {
		t.Fatal("started with no accounts: nothing is pending")
	}
}
