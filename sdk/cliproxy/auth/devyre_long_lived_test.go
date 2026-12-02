package auth

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
)

// devyreLongLivedManager registers a long-lived Claude token that ends at ends.
func devyreLongLivedManager(t *testing.T, ends time.Time, models ...string) (*Manager, *Auth) {
	t.Helper()
	m, auth := newCooldownMonotonicManager(t, models...)
	current, _ := m.GetByID(auth.ID)
	current.Metadata = map[string]any{
		"access_token":       "devyre-test-long-lived",
		"refresh_token":      "",
		"expired":            ends.Format(time.RFC3339),
		MetadataSignInEndsAt: tokenrefresh.FormatEnd(ends),
		MetadataLongLived:    true,
		"scope":              "user:inference",
	}
	if _, err := m.Update(WithSkipPersist(context.Background()), current); err != nil {
		t.Fatal(err)
	}
	long, _ := m.GetByID(auth.ID)
	return m, long
}

func TestDevyreALongLivedTokenIsKnownByItsMarkOrItsScope(t *testing.T) {
	cases := []struct {
		name string
		auth *Auth
		want bool
	}{
		{"marked", &Auth{Provider: "claude", Metadata: map[string]any{MetadataLongLived: true}}, true},
		{"upstream's other mark", &Auth{Provider: "claude", Metadata: map[string]any{"is_setup_token": true}}, true},
		{"inference alone", &Auth{Provider: "claude", Metadata: map[string]any{"scope": "user:inference"}}, true},
		{"a login's scope", &Auth{Provider: "claude", Metadata: map[string]any{"scope": "user:profile user:inference"}}, false},
		{"no scope said", &Auth{Provider: "claude", Metadata: map[string]any{"refresh_token": "r"}}, false},
		{"another provider", &Auth{Provider: "codex", Metadata: map[string]any{MetadataLongLived: true}}, false},
	}
	for _, c := range cases {
		if got := LongLived(c.auth); got != c.want {
			t.Errorf("%s: LongLived = %v, want %v", c.name, got, c.want)
		}
	}
}

// Nothing refreshes a long-lived token, however near its end; the listing says no one renews it.
func TestDevyreALongLivedTokenIsNeverRefreshed(t *testing.T) {
	m, long := devyreLongLivedManager(t, time.Now().Add(30*time.Minute), "model-a")
	now := time.Now()
	if m.shouldRefresh(long, now) {
		t.Fatal("a long-lived token near its end is due a refresh")
	}
	if _, due := nextRefreshCheckAt(now, long, time.Minute); due {
		t.Fatal("a long-lived token is scheduled for a refresh")
	}
	if RenewsAccessToken(long) {
		t.Fatal("a long-lived token is listed as renewed")
	}
	for _, route := range m.RefreshRoutes() {
		if route.Provider == long.Provider {
			t.Fatal("a wake looks at the way a long-lived token's refreshes would leave")
		}
	}
}

// Its sign-in ends when the token does, as its answer gave it: listed with that end, then ended at
// its time limit, and signed out from then on.
func TestDevyreALongLivedTokenEndsWhenItsAnswerSaid(t *testing.T) {
	ends := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	_, long := devyreLongLivedManager(t, ends, "model-a")
	if got, ok := SignInEndsAt(long); !ok || !got.Equal(ends) {
		t.Fatalf("sign-in end = %v (%v), want %v", got, ok, ends)
	}
	if status := SignInListedStatusOf(long, time.Now()); status.State != SignInFine {
		t.Fatalf("before its end: %+v, want fine", status)
	}
	past := ends.Add(time.Minute)
	status := SignInListedStatusOf(long, past)
	if status.State != SignInEnded || status.Reason != tokenrefresh.KindEnded || !status.Since.Equal(ends) {
		t.Fatalf("past its end: %+v, want ended at its time limit since its end", status)
	}
	if keepsSignIn(long, past) {
		t.Fatal("an ended long-lived token's refusals still read as passing")
	}
}

// Its 401 is a passing refusal as a refreshed token's is: retrying while held, refusing once the
// API refused it at two tries in a row (the same token: nothing renews it), cleared by a request
// that works. Never ended for words that do not say the token ended.
func TestDevyreALongLivedTokensRefusalIsAPassingOne(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	const model = "model-a"
	m, long := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), model)
	refusal := &Error{HTTPStatus: http.StatusUnauthorized, Message: `{"type":"error","error":{"type":"authentication_error","message":"OAuth access token is invalid"}}`}
	m.MarkResult(context.Background(), Result{AuthID: long.ID, Provider: long.Provider, Model: model, Error: refusal})
	cur, _ := m.GetByID(long.ID)
	now := time.Now()
	if listed := SignInListedStatusOf(cur, now); listed.State != SignInRetrying || listed.Reason != SignInReasonUnauthorized {
		t.Fatalf("listed %+v, want retrying", listed)
	}
	if _, passing := devyreAPIRefusalHold(cur, model, now); !passing {
		t.Fatal("a long-lived token's 401 is no passing refusal")
	}
	if DevyreSignedOut(cur) {
		t.Fatal("a long-lived token's passing refusal reads as signed out")
	}
	// The same token again a moment later is the same try; 31 minutes on, the next one.
	at := cur.devyreAPIRefused.at
	devyreNoteAPIRefusal(cur, Result{Error: refusal}, at.Add(time.Minute))
	if cur.devyreAPIRefused.count != 1 {
		t.Fatalf("a refusal a minute later counted as a try of its own: %d", cur.devyreAPIRefused.count)
	}
	next := at.Add(31 * time.Minute)
	devyreNoteAPIRefusal(cur, Result{Error: refusal}, next)
	cur.NextRetryAfter = next.Add(30 * time.Minute)
	if listed := SignInListedStatusOf(cur, next); listed.State != SignInRefusing || !listed.Since.Equal(at) {
		t.Fatalf("after two tries: %+v, want refusing since the first", listed)
	}
	if hasEndedSignIn(cur) {
		t.Fatal("words that do not say the token ended ended its sign-in")
	}
	devyreNoteAPIRefusal(cur, Result{Success: true}, next.Add(time.Hour))
	if cur.devyreAPIRefused.count != 0 {
		t.Fatal("a request that worked kept the refusals")
	}
}

// An answer that the token ended or was revoked ends its sign-in, kept in its file: a 401 or a
// 403 with Claude's words, as Claude Code reads them.
func TestDevyreALongLivedTokenTheAPISaysEndedIsSignedOut(t *testing.T) {
	cases := []struct {
		status int
		words  string
		kind   tokenrefresh.Kind
	}{
		{http.StatusUnauthorized, "OAuth token has been revoked. Please obtain a new token.", tokenrefresh.KindRevoked},
		{http.StatusForbidden, "OAuth token has been revoked.", tokenrefresh.KindRevoked},
		{http.StatusUnauthorized, "OAuth access token has been revoked", tokenrefresh.KindRevoked},
		{http.StatusForbidden, "Organization access has been revoked", tokenrefresh.KindRevoked},
		{http.StatusUnauthorized, "OAuth token has expired. Please obtain a new token.", tokenrefresh.KindEnded},
	}
	for _, c := range cases {
		previous := quotaCooldownDisabled.Load()
		quotaCooldownDisabled.Store(false)
		const model = "model-a"
		m, long := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), model)
		body := `{"type":"error","error":{"type":"authentication_error","message":"` + c.words + `"}}`
		m.MarkResult(context.Background(), Result{AuthID: long.ID, Provider: long.Provider, Model: model, Error: &Error{HTTPStatus: c.status, Message: body}})
		cur, _ := m.GetByID(long.ID)
		quotaCooldownDisabled.Store(previous)
		listed := SignInListedStatusOf(cur, time.Now())
		if listed.State != SignInEnded || listed.Reason != c.kind || !strings.Contains(listed.Answer, "authentication_error") {
			t.Fatalf("%d %q: listed %+v, want ended (%s) with the API's answer", c.status, c.words, listed, c.kind)
		}
		if _, kept := cur.Metadata[MetadataSignInEnded]; !kept {
			t.Fatalf("%q: the token file does not keep that the sign-in ended", c.words)
		}
		if _, passing := devyreAPIRefusalHold(cur, model, time.Now()); passing {
			t.Fatalf("%q: an ended long-lived token reads as a passing refusal", c.words)
		}
		if !DevyreSignedOut(cur) {
			t.Fatalf("%q: an ended long-lived token is not signed out", c.words)
		}
	}
}

// The same words on a refreshed sign-in end nothing: its refresh says whether it ended.
func TestDevyreARevokedWordOnARefreshedSignInEndsNothing(t *testing.T) {
	m, renewed := devyreRenewedManager(t, "model-a")
	m.MarkResult(context.Background(), Result{AuthID: renewed.ID, Provider: renewed.Provider, Model: "model-a",
		Error: &Error{HTTPStatus: http.StatusUnauthorized, Message: "OAuth token has been revoked"}})
	cur, _ := m.GetByID(renewed.ID)
	if hasEndedSignIn(cur) {
		t.Fatal("a refreshed sign-in's 401 ended it")
	}
}

// A sign-in replacing a long-lived token takes none of its kind: the mark, the scope and the
// revocation token are the replaced sign-in's own.
func TestDevyreANewSignInTakesNoneOfALongLivedTokensKind(t *testing.T) {
	target := &Auth{Provider: "claude", Metadata: map[string]any{"access_token": "new", "refresh_token": "new-refresh"}}
	MergeExistingAuthMetadata(target, map[string]any{
		"access_token": "old", MetadataLongLived: true, "scope": "user:inference",
		MetadataRevocationToken: "old-refresh", "claude_device_ids": []any{"d"},
	})
	for _, key := range []string{MetadataLongLived, "scope", MetadataRevocationToken} {
		if _, taken := target.Metadata[key]; taken {
			t.Errorf("the new sign-in took the old one's %s", key)
		}
	}
	if _, kept := target.Metadata["claude_device_ids"]; !kept {
		t.Error("the new sign-in lost what is the credential's own")
	}
	if LongLived(target) {
		t.Error("a four-week sign-in after a long-lived token reads as long-lived")
	}
}
