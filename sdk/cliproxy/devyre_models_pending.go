package cliproxy

import (
	"errors"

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
// hour). A network failure, a time-out, a 429 or a server error stays pending,
// and is asked again soon.
func devyreDefinitiveRefusal(err error, auth *coreauth.Auth) bool {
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
		var forbidden interface{ ListForbidden() bool }
		return errors.As(err, &forbidden) && forbidden.ListForbidden() && devyreRequestServed(auth)
	}
	return refused.Definitive()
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
