package cliproxy

import (
	"errors"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyreDefinitiveRefusal reports whether an account's model lookup failed on an
// answer asking again soon cannot change (executor.DevyreModelListRefused: a
// 4xx other than 408 or 429): the learners then count the credential as
// answered, with no models of its own, so its pending state ends
// (claudeaccountmodels.Pending, codexaccountmodels.Pending). A refusal of the
// credential itself (401, 403) is such an answer only for a credential known to
// be signed out (coreauth.DevyreSignedOut): at a router's start every lookup can
// answer 401 while requests on the same tokens work seconds later. A network
// failure, a time-out, a 429 or a server error stays pending, and is asked
// again soon.
func devyreDefinitiveRefusal(err error, auth *coreauth.Auth) bool {
	var refused interface {
		Definitive() bool
		SignInRefused() bool
	}
	if !errors.As(err, &refused) {
		return false
	}
	if refused.SignInRefused() {
		return coreauth.DevyreSignedOut(auth)
	}
	return refused.Definitive()
}
