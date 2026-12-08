package executor

import "fmt"

// DevyreModelListRefused is an account's model lookup its provider answered
// with a status other than 200 (devyre): its status and the API's words, its
// error's code and message (logging.RefusalWords); never the rest of the body,
// which can carry account details. Before round 16 of Anvil's convenience audit
// (A6, A9) it kept the status alone, and a refused lookup's hold said
// "unauthorized" of a token the API said was revoked.
type DevyreModelListRefused struct {
	// What was asked, as the error names it ("claude account models: the list").
	What string
	// Status is the provider's HTTP status.
	Status int
	// Words are the API's code and message ("token_revoked: …"); "" for none.
	Words string
}

func (e *DevyreModelListRefused) Error() string {
	if e.Words != "" {
		return fmt.Sprintf("%s answered %d (%s)", e.What, e.Status, e.Words)
	}
	return fmt.Sprintf("%s answered %d", e.What, e.Status)
}

// ListWords are the API's words, for the hold of the credential's reads a 401
// starts (cliproxy devyreLookUp, coreauth NoteReadRefused).
func (e *DevyreModelListRefused) ListWords() string {
	return e.Words
}

// Definitive reports whether asking again soon cannot change the answer: the
// provider refused the request (a 4xx), not a passing 408 or 429, nor a server
// error. The learners count such a credential as answered, with no models of its
// own, so its account's list is known (claudeaccountmodels.Pending): it never
// holds every unknown model as passing. A refused credential (401, 403) is no
// such answer by itself (SignInRefused): on 2026-11-27 every Claude lookup at a
// router's start answered 401 while requests on the same tokens worked seconds
// later; only a credential known to be signed out answers so.
func (e *DevyreModelListRefused) Definitive() bool {
	return e.Status >= 400 && e.Status < 500 && e.Status != 408 && e.Status != 429 &&
		!e.SignInRefused()
}

// SignInRefused reports whether the provider refused the credential itself (401,
// 403): an answer only for a credential known to be signed out.
func (e *DevyreModelListRefused) SignInRefused() bool {
	return e.Status == 401 || e.Status == 403
}

// ListForbidden reports whether the provider forbade the credential its list (403):
// an answer once a request through the credential has succeeded, the account
// working but not allowed to read its list (cliproxy devyreDefinitiveRefusal).
func (e *DevyreModelListRefused) ListForbidden() bool {
	return e.Status == 403
}

// ListStatus is the provider's HTTP status, for the lines that say what a lookup answered.
func (e *DevyreModelListRefused) ListStatus() int {
	return e.Status
}
