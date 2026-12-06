package cliproxy

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyreDefinitiveRefusal reports whether an account's model lookup that failed (err) is an answer
// asking again soon cannot change. The learners, Codex's and Claude's alike, then count the
// credential as answered, with no models of its own, so its pending state ends
// (codexaccountmodels.Pending, claudeaccountmodels.Pending): its catalog stands, and Claude's sends
// a model no list names to it on trial (devyre_claude_model_trials.go). One rule for both:
//
//   - A refusal of the request (executor.DevyreModelListRefused.Definitive: a 4xx other than 401,
//     403, 408 or 429) is such an answer at once.
//   - A refusal of the credential itself (401, 403) is one once it is known not to be passing: its
//     reads are held (held: the API refused its reads with its token, renewed once and refused
//     again, devyre_lookup_refusal.go; a lookup made while they are held asks nothing), its
//     token's scope reaches no reads (coreauth.InferenceOnly: a long-lived Claude token's
//     `user:inference`, for which Claude Code itself reads no list), a request through it has
//     worked in this launch (devyreRequestServed: the account works and may not read its list),
//     its sign-in ended (coreauth.DevyreSignedOut), or every lookup since its first in this launch
//     was refused across the backstop (refusedAcrossBackstop, devyreRefusedLookups: it may never
//     serve a request).
//   - A network failure, a time-out, a 429 or a server error stays pending, and is asked again
//     soon.
//
// At a router's start on 2026-11-27 every Claude lookup answered 401 while requests on the same
// tokens worked seconds later (tokens that had run out, which nothing holds): such a refusal is no
// answer until one of the above says so. Until round 12 of Anvil's convenience audit (A/B's F2) a
// 401 was an answer only for a signed-out credential, and Claude's learner kept a credential
// whose reads were held pending where Codex's counted it answered: a Claude credential whose list
// was refused 401 while its requests worked kept Claude's lists not known for the whole launch,
// every start in the router's first 90 s waiting out the backstop and a Claude model the catalog
// lacks "Waiting for the model list" until a restart. A 403 had counted so since Anvil's round 3
// audit (F5: one Claude account's 403 on every lookup kept Claude's lists not known for the whole
// launch, its menus settling, a model nobody serves passing for half an hour). An answer a
// credential had stands through any refusal.
func devyreDefinitiveRefusal(err error, auth *coreauth.Auth, held, refusedAcrossBackstop bool) bool {
	if err == nil {
		return false
	}
	if held {
		return true
	}
	var refused interface {
		Definitive() bool
		SignInRefused() bool
	}
	if !errors.As(err, &refused) {
		return false
	}
	if refused.SignInRefused() {
		return coreauth.DevyreSignedOut(auth) || coreauth.InferenceOnly(auth) ||
			devyreRequestServed(auth) || refusedAcrossBackstop
	}
	return refused.Definitive()
}

// devyreSignInRefused reports whether a lookup's error is the provider refusing the credential
// itself (401, 403).
func devyreSignInRefused(err error) bool {
	var refused interface{ SignInRefused() bool }
	return err != nil && errors.As(err, &refused) && refused.SignInRefused()
}

// devyreLookupJudged is what one credential's lookup says (devyreJudgeLookup).
type devyreLookupJudged struct {
	// answered: it failed in a way asking again soon cannot change (devyreDefinitiveRefusal).
	answered bool
	// held: its reads are held, until heldUntil; newHold: a hold its lookups have not said yet.
	held      bool
	heldUntil time.Time
	newHold   bool
}

// devyreJudgeLookup takes one credential's lookup (err: nil for one that worked), for either
// learner, against what its lookups met before in this launch (lookups) and what its manager holds
// of its reads (manager: nil in tests without one). A refusal of a token that ran out says nothing
// (devyreTokenRanOut): the refresh loop renews it, and it is neither an answer, unless the sign-in
// ended, nor counted toward the backstop, as on 2026-11-27, when every lookup at a router's start
// met a 401 on tokens renewed a second later; a token endpoint that keeps failing (a 5xx, a 429)
// would otherwise have counted it answered across the backstop, its list never asked again for 15
// minutes (the review of round 12's F2).
func devyreJudgeLookup(manager *coreauth.Manager, lookups *devyreRefusedLookups, auth *coreauth.Auth, err error, now time.Time) devyreLookupJudged {
	until, held := devyreHeldReads(manager, auth, err, now)
	if !held && devyreSignInRefused(err) && devyreTokenRanOut(auth, now) {
		return devyreLookupJudged{answered: coreauth.DevyreSignedOut(auth)}
	}
	across := lookups.note(auth.ID, held || devyreSignInRefused(err), now)
	judged := devyreLookupJudged{answered: devyreDefinitiveRefusal(err, auth, held, across)}
	if held {
		judged.held, judged.heldUntil = true, until
		judged.newHold = lookups.newHold(auth.ID, until)
	}
	return judged
}

// devyreTokenRanOut reports whether auth's access token has run out at now, by what it says of its
// expiry: its 401 then says nothing of the credential (coreauth's read refusals read it so too).
func devyreTokenRanOut(auth *coreauth.Auth, now time.Time) bool {
	expiry, ok := auth.ExpirationTime()
	return ok && !expiry.IsZero() && !expiry.After(now)
}

// devyreHeldReads reports whether auth's reads are held after its lookup (err: a lookup not made
// while they were, or one refused into a hold now), and until when.
func devyreHeldReads(manager *coreauth.Manager, auth *coreauth.Auth, err error, now time.Time) (time.Time, bool) {
	var held *devyreReadsHeld
	if errors.As(err, &held) {
		return held.Until, true
	}
	if devyreListStatus(err) != http.StatusUnauthorized || manager == nil || auth == nil {
		return time.Time{}, false
	}
	current, ok := manager.GetByID(auth.ID)
	if !ok {
		return time.Time{}, false
	}
	return coreauth.ReadsHeldUntil(current, now)
}

// devyreRefusedLookups remembers, by credential, since when its lookups have been refused for the
// credential (401, 403, or waiting with its held reads) from its first in this launch, every one
// since refused too, and the end of the hold of reads its lookups last said. The F5 account of
// Anvil's round 3 audit answered 403 to every lookup from 2026-11-26 on and may never serve a
// request, so a 403 counted only once one succeeded (devyreRequestServed) kept Claude's lists not
// known all launch, then known by the backstop alone. Its refusal at the first lookup and again
// once the backstop has passed since is its answer (devyreDefinitiveRefusal); a 401 so too since
// round 12 (A/B's F2).
type devyreRefusedLookups struct {
	mu sync.Mutex
	// looked holds the credentials asked in this launch, whatever they answered.
	looked map[string]bool
	// since holds, for those whose first lookup was refused and every one since, when it was.
	since map[string]time.Time
	// heldUntil is, by credential, the end of the hold of reads its lookups last said they wait for.
	heldUntil map[string]time.Time
}

func newDevyreRefusedLookups() *devyreRefusedLookups {
	return &devyreRefusedLookups{
		looked:    make(map[string]bool),
		since:     make(map[string]time.Time),
		heldUntil: make(map[string]time.Time),
	}
}

// note takes one lookup's outcome for a credential (refused or not) and reports whether its
// lookups have been refused from its first on for the backstop's length or more.
func (f *devyreRefusedLookups) note(authID string, refused bool, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	first := !f.looked[authID]
	f.looked[authID] = true
	if !refused {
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

// newHold reports whether a hold until until is one this credential's lookups have not said yet:
// a refused read never lengthens a hold under way, so each hold has an end of its own (round 11 of
// Anvil's convenience audit, F9: 96 warnings a day of one refused token).
func (f *devyreRefusedLookups) newHold(authID string, until time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if said, ok := f.heldUntil[authID]; ok && said.Equal(until) {
		return false
	}
	f.heldUntil[authID] = until
	return true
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
