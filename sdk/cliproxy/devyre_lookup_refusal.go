package cliproxy

// devyre: an account's model lookup the provider's API refused (a 401 on a token that has not run
// out) renews the token once and looks again, and what the last lookup met holds or frees the
// account's reads, never its requests, as for every read of an account (coreauth.Manager.RenewForRead;
// devyre/README.md, "A read the API refuses"). Before, a lookup's 401 left the catalog as it was and
// nothing else: OpenAI refused a Mac's ChatGPT account's catalog 16 times in four hours on
// 2026-12-04 while the account was listed as fine. A lookup made while its reads are held asks
// nothing: it waits with them (devyreReadsHeld), and the first after the hold's end is the one that
// asks again, freeing them where it works (Anvil's convenience audit, round 11, F9: a ChatGPT
// account's refused catalog was asked every 15 minutes through every hold, a warning each time).

import (
	"context"
	"errors"
	"net/http"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyreReadsHeld is a lookup not made: the credential's reads are held until Until, as the API
// refused them with its token (coreauth.ReadsHeld).
type devyreReadsHeld struct {
	Until time.Time
}

func (e *devyreReadsHeld) Error() string {
	return "its reads are held until " + e.Until.UTC().Format(time.RFC3339) + ": the API refuses its token"
}

// devyreLookUp makes one credential's lookup with its token (lookup), through manager where there is
// one: none while its reads are held (a *devyreReadsHeld, asking nothing), else a 401 renews the
// token once and looks again with the renewed credential, and the last lookup's 401, with the API's
// words (devyreListWords), or answer is noted against the token it carried. Claude's lookups and
// Codex's alike.
func devyreLookUp[T any](ctx context.Context, manager *coreauth.Manager, auth *coreauth.Auth, lookup func(*coreauth.Auth) (T, error)) (T, error) {
	if manager != nil && auth != nil {
		if until, held := coreauth.ReadsHeldUntil(auth, time.Now()); held {
			var none T
			return none, &devyreReadsHeld{Until: until}
		}
	}
	value, err := lookup(auth)
	if manager == nil || auth == nil {
		return value, err
	}
	sent := auth
	if devyreListStatus(err) == http.StatusUnauthorized {
		if renewed, ok := manager.RenewForRead(ctx, auth); ok {
			value, err = lookup(renewed)
			sent = renewed
		}
	}
	switch {
	case devyreListStatus(err) == http.StatusUnauthorized:
		manager.NoteReadRefused(ctx, sent, devyreListWords(err))
	case err == nil:
		manager.NoteReadAnswered(ctx, sent)
	}
	return value, err
}

// devyreListWords are the API's words for a refused lookup (executor.DevyreModelListRefused: its
// error's code and message, never its body), "" for none: what the hold of the credential's reads
// says (round 16 of Anvil's convenience audit, A6, A9: it said "unauthorized" of a token OpenAI said
// was revoked).
func devyreListWords(err error) string {
	var refused interface{ ListWords() string }
	if errors.As(err, &refused) {
		return refused.ListWords()
	}
	return ""
}

// devyreManager is the service's credential manager, nil without one (tests).
func (s *Service) devyreManager() *coreauth.Manager {
	if s == nil {
		return nil
	}
	return s.coreManager
}
