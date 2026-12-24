package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// devyre: what a Responses websocket's request ends with when ChatGPT answers it with the account's
// usage limit (devyre/README.md, "A used-up account is said at once when no other serves"). The
// stream brings the answer here, so the credential is held until its limit resets before the
// client's socket closes; the handler then asks whether another credential serves the model
// (DevyreAnotherServes) and tells the client the limit, or closes for it to reconnect to that one.

// DevyreUsageLimitReached reports whether err is ChatGPT's refusal of a request for the account's
// usage limit (codexUsageLimitError): its own words, never the router's model cooldown.
func DevyreUsageLimitReached(err error) bool {
	var status interface{ StatusCode() int }
	return err != nil && errors.As(err, &status) && status.StatusCode() == http.StatusTooManyRequests &&
		codexUsageLimitError(&Error{HTTPStatus: http.StatusTooManyRequests, Message: err.Error()})
}

// devyreSocketMetLimit reports whether err, which began a stream, is a usage limit the upstream
// answered on the websocket its client's websocket runs on. Such a request is not moved to another
// credential in place: its client reconnects and is served by that one. With steering the duplex
// stream owns the socket and the request moves in place, as it does after a refused handshake.
func devyreSocketMetLimit(ctx context.Context, auth *Auth, err error) bool {
	var began *streamBootstrapError
	return cliproxyexecutor.DownstreamWebsocket(ctx) && cliproxyexecutor.WebsocketInputFromContext(ctx) == nil &&
		canonicalSchedulingProvider(executorKeyFromAuth(auth)) == "codex" && authWebsocketsEnabled(auth) &&
		errors.As(err, &began) && DevyreUsageLimitReached(err)
}

// DevyreAnotherServes reports whether a credential other than refusedID could take a request for
// routeModel from one of providers now, by the state selection reads: on, eligible for the request,
// offering the model, and neither held, signed out nor reconnecting. Nothing is picked. Under Home,
// which picks the credentials itself, it is not known here, and so said to be.
func (m *Manager) DevyreAnotherServes(ctx context.Context, providers []string, routeModel, refusedID string) bool {
	if m == nil {
		return false
	}
	if m.HomeEnabled() {
		return true
	}
	served := make(map[string]struct{}, len(providers))
	for _, provider := range providers {
		if key := canonicalSchedulingProvider(provider); key != "" {
			served[key] = struct{}{}
		}
	}
	eligibility := authSelectionEligibilityForRequest(ctx, cliproxyexecutor.Options{})
	models, now := registry.GetGlobalRegistry(), time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, candidate := range m.auths {
		if candidate == nil || candidate.ID == refusedID || !eligibility.allows(candidate) {
			continue
		}
		provider := executorKeyFromAuth(candidate)
		if _, ok := served[canonicalSchedulingProvider(provider)]; !ok {
			continue
		}
		if _, ok := m.executorLocked(provider); !ok {
			continue
		}
		if strings.TrimSpace(routeModel) != "" && !m.authSupportsRouteModel(models, candidate, routeModel) {
			continue
		}
		if blocked, _, _ := isAuthBlockedForModel(candidate, m.selectionModelForAuth(candidate, routeModel), now); !blocked {
			return true
		}
	}
	return false
}
