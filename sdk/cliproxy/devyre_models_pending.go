package cliproxy

import "errors"

// devyreDefinitiveRefusal reports whether an account's model lookup failed on an
// answer asking again soon cannot change (executor.DevyreModelListRefused: a
// 4xx other than 408 or 429): the learners then count the credential as
// answered, with no models of its own, so its pending state ends
// (claudeaccountmodels.Pending, codexaccountmodels.Pending). A network failure,
// a time-out, a 429 or a server error stays pending, and is asked again soon.
func devyreDefinitiveRefusal(err error) bool {
	var refused interface{ Definitive() bool }
	return errors.As(err, &refused) && refused.Definitive()
}
