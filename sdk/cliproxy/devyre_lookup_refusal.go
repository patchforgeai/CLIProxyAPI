package cliproxy

// devyre: an account's model lookup the provider's API refused (a 401 on a token that has not run
// out) renews the token once and looks again, and what the last lookup met holds or frees the
// account's reads, never its requests, as for every read of an account (coreauth.Manager.RenewForRead;
// devyre/README.md, "A read the API refuses"). Before, a lookup's 401 left the catalog as it was and
// nothing else: OpenAI refused a Mac's ChatGPT account's catalog 16 times in four hours on
// 2026-12-04 while the account was listed as fine. The lookups go on at their own pace while its
// reads are held (every 15 minutes, `devyreCodexModelsTTL`): one that works frees them.

import (
	"context"
	"net/http"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyreLookUp makes one credential's lookup with its token (lookup), through manager where there is
// one: a 401 renews the token once and looks again with the renewed credential, and the last
// lookup's 401 or answer is noted against the token it carried.
func devyreLookUp[T any](ctx context.Context, manager *coreauth.Manager, auth *coreauth.Auth, lookup func(*coreauth.Auth) (T, error)) (T, error) {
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
		manager.NoteReadRefused(ctx, sent, "")
	case err == nil:
		manager.NoteReadAnswered(ctx, sent)
	}
	return value, err
}

// devyreManager is the service's credential manager, nil without one (tests).
func (s *Service) devyreManager() *coreauth.Manager {
	if s == nil {
		return nil
	}
	return s.coreManager
}
