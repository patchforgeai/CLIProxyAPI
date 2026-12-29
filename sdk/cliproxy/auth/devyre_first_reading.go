package auth

// devyre: the first reading of an inference-only Claude account (devyre_long_lived.go). Anthropic
// gives such a token no usage page, so what is left of the account's limits is known only from the
// headers of its replies, and an account that no request reached has none. The selector then ranks
// it behind every account it can weigh, so no request ever reaches it: an account added while
// another one served stayed unread and unused for hours, a week of its quota about to lapse
// (2026-12-29). So the supervising app asks for the reading itself
// (POST /v8/management/routing/quota-readings/ask), as the account is added and again whenever it
// holds none: one request of the router's own (devyre_ask.go), on the cheapest model the account
// serves, whose reply's headers are the reading.

import (
	"errors"
	"net/http"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/quotareading"
	log "github.com/sirupsen/logrus"
)

// ErrReadingNotAsked is DevyreAskReading's answer for a credential it asks nothing of now: none of
// its replies would be a reading, or something else holds it.
var ErrReadingNotAsked = errors.New("the credential is not asked for a reading now")

// DevyreAskReading has an inference-only credential's first reading asked for: whether it holds a
// reading of the account's shared limits afterwards, and the provider's status, 0 where nothing was
// sent (a reading was there already) or no answer came. A model the account does not have (404)
// has the next cheapest asked. ErrReadingNotAsked for a credential the router reads otherwise,
// one turned off, signed out or held (its account refused, which has a question of its own:
// devyre_account_hold_try.go; a limit; another refusal), and one a request of the router's own is
// on its way for.
func (m *Manager) DevyreAskReading(authID string) (read bool, status int, err error) {
	if m == nil {
		return false, 0, ErrReadingNotAsked
	}
	models := devyreAskModels(authID)
	now := time.Now()
	m.mu.Lock()
	auth := m.auths[authID]
	if auth == nil || !InferenceOnly(auth) {
		m.mu.Unlock()
		return false, 0, ErrReadingNotAsked
	}
	if hasSharedReading(auth, now) {
		m.mu.Unlock()
		return true, 0, nil
	}
	blocked, _, _ := isAuthBlockedForModel(auth, models[0], now)
	if blocked || auth.Disabled || auth.Status == StatusDisabled || m.devyre.asking[authID] ||
		auth.devyreHold.held() || signInStatusAt(auth, now).State == SignInEnded {
		m.mu.Unlock()
		return false, 0, ErrReadingNotAsked
	}
	if m.devyre.asking == nil {
		m.devyre.asking = make(map[string]bool)
	}
	m.devyre.asking[authID] = true
	snapshot := auth.Clone()
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.devyre.asking, authID)
		m.mu.Unlock()
	}()

	for _, model := range models {
		result := m.devyreAsk(snapshot, model)
		status = http.StatusOK
		if !result.Success {
			status = 0
			if result.Error != nil {
				status = result.Error.StatusCode()
			}
		}
		if status != http.StatusNotFound {
			break
		}
	}

	m.mu.RLock()
	auth = m.auths[authID]
	read = auth != nil && hasSharedReading(auth, time.Now())
	m.mu.RUnlock()
	log.WithFields(signInLogFields(snapshot)).WithFields(log.Fields{"status": status, "read": read}).
		Infof("%s: asked for its account's first reading: read %t, status %d", signInName(snapshot), read, status)
	return read, status, nil
}

// hasSharedReading reports whether the router holds a reading of a limit every model of the account
// shares (its 5-hour or its weekly one), from its replies or passed here: what it is ranked by.
func hasSharedReading(auth *Auth, now time.Time) bool {
	reading := quotareading.Effective(quotareading.Default(), auth.ID, auth.Provider, auth.Quota.Signals, auth.Quota.ObservedAt, now)
	for _, window := range reading.Windows {
		if window.Kind == quotareading.KindShort || window.Kind == quotareading.KindLong {
			return true
		}
	}
	return false
}
