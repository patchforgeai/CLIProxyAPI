package cliproxy

import (
	"errors"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyreDefinitiveRefusal reports whether an account's model lookup failed on an
// answer asking again soon cannot change (executor.DevyreModelListRefused: a
// 4xx other than 408 or 429): the learners then count the credential as
// answered, with no models of its own, so its pending state ends
// (claudeaccountmodels.Pending, codexaccountmodels.Pending). A refusal of the
// credential itself (401, 403) is such an answer only for a credential known to
// be signed out (coreauth.DevyreSignedOut): at a router's start every lookup can
// answer 401 while requests on the same tokens work seconds later. A list
// forbidden (403) to a credential whose requests have succeeded in this launch
// (devyreRequestServed) is such an answer too: the account works and may not read
// its list, which asking again does not change (Anvil's round 3 audit, F5: one
// Claude account's 403 on every lookup kept Claude's lists not known for the
// whole launch, its menus settling, a model nobody serves passing for half an
// hour). So is a list forbidden from the credential's first lookup in this launch
// on, every lookup since, across the backstop (`forbiddenAcrossBackstop`,
// devyreForbiddenLookups): that account may never serve a request, and its 403
// is no passing state. A 401 never is. A network failure, a time-out, a 429 or a
// server error stays pending, and is asked again soon.
func devyreDefinitiveRefusal(err error, auth *coreauth.Auth, forbiddenAcrossBackstop bool) bool {
	var refused interface {
		Definitive() bool
		SignInRefused() bool
	}
	if !errors.As(err, &refused) {
		return false
	}
	if refused.SignInRefused() {
		if coreauth.DevyreSignedOut(auth) {
			return true
		}
		return devyreListForbidden(err) && (devyreRequestServed(auth) || forbiddenAcrossBackstop)
	}
	return refused.Definitive()
}

// devyreListForbidden reports whether a lookup's error is its list forbidden (403).
func devyreListForbidden(err error) bool {
	var forbidden interface{ ListForbidden() bool }
	return err != nil && errors.As(err, &forbidden) && forbidden.ListForbidden()
}

// devyreForbiddenLookups remembers, by credential, since when its model list has been forbidden
// (403) from its first lookup in this launch, every lookup since forbidden too. The F5 account of
// Anvil's round 3 audit answered 403 to every lookup from 2026-11-26 on and may never serve a
// request, so a 403 counted only once one succeeded (devyreRequestServed) kept Claude's lists not
// known all launch, then known by the backstop alone. Its 403 at the first lookup and again once
// the backstop has passed since is its answer (devyreDefinitiveRefusal).
type devyreForbiddenLookups struct {
	mu sync.Mutex
	// looked holds the credentials asked in this launch, whatever they answered.
	looked map[string]bool
	// since holds, for those whose first lookup was forbidden and every one since, when it was.
	since map[string]time.Time
}

func newDevyreForbiddenLookups() *devyreForbiddenLookups {
	return &devyreForbiddenLookups{looked: make(map[string]bool), since: make(map[string]time.Time)}
}

// note takes one lookup's outcome for a credential (forbidden or not) and reports whether its list
// has been forbidden from its first lookup on for the backstop's length or more.
func (f *devyreForbiddenLookups) note(authID string, forbidden bool, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	first := !f.looked[authID]
	f.looked[authID] = true
	if !forbidden {
		delete(f.since, authID)
		return false
	}
	at, ok := f.since[authID]
	if !ok {
		if first {
			f.since[authID] = now
		}
		return false
	}
	return now.Sub(at) >= handlers.ModelsKnownBackstop
}

// devyreStartAccountModels installs the accounts' model learners (Codex's, Claude's,
// Antigravity's) and starts their first lookups, then says the accounts' models started
// (handlers.DevyreAccountsModelsStarted): from here each learner's own pending state says whether
// its accounts' lists are known, every credential the start loaded counting as unanswered until
// its lookup answers (claudeaccountmodels.Pending). Until then the router's start holds every
// model pending (handlers.DevyreAccountsModelsStarting, set before the port opens): its port opens
// first, so the management API answers at once, and no list says it is known in between.
func (s *Service) devyreStartAccountModels() {
	// devyre: the models OpenAI offers each Codex account.
	s.devyreStartCodexAccountModels()
	// devyre: the models Anthropic offers each Claude account.
	s.devyreStartClaudeAccountModels()
	// devyre: the models Google offers each Antigravity account.
	s.devyreStartAntigravityAccountModels()
	handlers.DevyreAccountsModelsStarted()
}

// devyreRequestServed reports whether a request through the credential has succeeded in this
// launch: its token works, whatever its model list answers (devyreDefinitiveRefusal).
func devyreRequestServed(auth *coreauth.Auth) bool {
	return auth != nil && auth.Success > 0
}
