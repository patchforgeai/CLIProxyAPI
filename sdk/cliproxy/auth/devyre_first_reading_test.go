package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/quotareading"
)

// 2026-12-29: an account added while another served had no reading, so it ranked behind the other
// and no request reached it, its week about to lapse. One request of one token, on the cheapest
// model it serves, reads it, and it is ranked by what it has left at once; it is asked only once.
func TestDevyreAnAccountNoRequestReachedIsReadOnce(t *testing.T) {
	devyreCooling(t)
	m, a := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "claude-opus-5-6", "claude-haiku-5-5", "claude-haiku-4-5")
	t.Cleanup(func() { quotareading.Default().Forget(a.ID) })
	var asked []string
	devyreReplies(m, 0, &asked)
	view := func() ExpiringFirstView {
		current, _ := m.GetByID(a.ID)
		return ViewExpiringFirst(current, "claude-opus-5-6", quotareading.Default(), time.Now(), quotareading.Thresholds{})
	}
	if view().Evaluation.UrgencyKnown {
		t.Fatal("precondition failed: ranked before it was read")
	}
	read, status, err := m.DevyreAskReading(a.ID)
	if err != nil || !read || status != http.StatusOK {
		t.Fatalf("asked: read %t, status %d, %v; want read, 200", read, status, err)
	}
	if len(asked) != 1 || asked[0] != "claude-haiku-5-5" {
		t.Fatalf("asked on %v, want once, on the cheapest model's newest", asked)
	}
	if got := view().Evaluation; !got.UrgencyKnown || !got.Usable {
		t.Fatalf("evaluated %+v once read, want ranked", got)
	}
	if read, status, err = m.DevyreAskReading(a.ID); err != nil || !read || status != 0 || len(asked) != 1 {
		t.Fatalf("asked again: read %t, status %d, %v, %d requests; want its reading, nothing sent", read, status, err, len(asked))
	}
}

// A model the account does not have says nothing of the account: the next cheapest is asked. Any
// other answer is the account's, whatever it gave.
func TestDevyreAModelTheAccountLacksHasTheNextAsked(t *testing.T) {
	devyreCooling(t)
	m, a := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "claude-sonnet-5-6", "claude-haiku-5-5")
	t.Cleanup(func() { quotareading.Default().Forget(a.ID) })
	var asked []string
	m.devyre.ask = func(_ context.Context, _ *Auth, model string) error {
		asked = append(asked, model)
		if model == "claude-haiku-5-5" {
			return &Error{HTTPStatus: http.StatusNotFound, Message: "model: claude-haiku-5-5"}
		}
		return &Error{HTTPStatus: http.StatusServiceUnavailable, Message: "overloaded"}
	}
	read, status, err := m.DevyreAskReading(a.ID)
	if err != nil || read || status != http.StatusServiceUnavailable {
		t.Fatalf("asked: read %t, status %d, %v; want unread, 503", read, status, err)
	}
	if len(asked) != 2 || asked[1] != "claude-sonnet-5-6" {
		t.Fatalf("asked on %v, want the next cheapest after the 404 and no more", asked)
	}
}

// Nothing is asked of an account whose usage the router reads otherwise, nor of one that could not
// answer, nor twice at once.
func TestDevyreAReadingIsAskedOnlyWhereAReplyWouldBeOne(t *testing.T) {
	devyreCooling(t)
	cases := []struct {
		name   string
		change func(m *Manager, auth *Auth)
	}{
		{"a sign-in that reads its usage page", func(_ *Manager, auth *Auth) {
			auth.Metadata = map[string]any{"access_token": "a", "refresh_token": "r", "scope": "user:profile user:inference"}
		}},
		{"turned off", func(_ *Manager, auth *Auth) { auth.Disabled, auth.Status = true, StatusDisabled }},
		{"past its end", func(_ *Manager, auth *Auth) {
			auth.Metadata[MetadataSignInEndsAt] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
		}},
		{"its account held", func(_ *Manager, auth *Auth) {
			auth.devyreHold = accountHold{refusal: refusedForTerms, since: time.Now()}
		}},
		{"a request of the router's own on its way", func(m *Manager, auth *Auth) {
			m.devyre.asking = map[string]bool{auth.ID: true}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, a := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "claude-haiku-5-5")
			var asked []string
			devyreReplies(m, 0, &asked)
			m.mu.Lock()
			c.change(m, m.auths[a.ID])
			m.mu.Unlock()
			if _, _, err := m.DevyreAskReading(a.ID); err != ErrReadingNotAsked || len(asked) != 0 {
				t.Fatalf("got %v after %d requests, want not asked", err, len(asked))
			}
		})
	}
	if _, _, err := NewManager(nil, nil, nil).DevyreAskReading("nobody"); err != ErrReadingNotAsked {
		t.Fatalf("an unknown credential: %v, want not asked", err)
	}
}
