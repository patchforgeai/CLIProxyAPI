package executor

import "fmt"

// DevyreModelListRefused is an account's model lookup its provider answered
// with a status other than 200 (devyre): the body is not kept, as it can carry
// account details.
type DevyreModelListRefused struct {
	// What was asked, as the error names it ("claude account models: the list").
	What string
	// Status is the provider's HTTP status.
	Status int
}

func (e *DevyreModelListRefused) Error() string {
	return fmt.Sprintf("%s answered %d", e.What, e.Status)
}

// Definitive reports whether asking again soon cannot change the answer: the
// provider refused the credential or the request (a 4xx), not a passing 408 or
// 429, nor a server error. The learners count such a credential as answered,
// with no models of its own, so its account's list is known
// (claudeaccountmodels.Pending): it never holds every unknown model as passing.
func (e *DevyreModelListRefused) Definitive() bool {
	return e.Status >= 400 && e.Status < 500 && e.Status != 408 && e.Status != 429
}
