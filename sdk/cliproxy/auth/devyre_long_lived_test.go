package auth

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	internallogging "github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"unsafe"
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
		m.MarkResult(context.Background(), Result{AuthID: long.ID, Provider: long.Provider, Model: model, Error: &Error{HTTPStatus: c.status, Message: body}, SentWith: TokenDigest("devyre-test-long-lived")})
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

// The attack on Anvil's long-lived tokens, finding 1 (its probe): a renewal replaced a long-lived
// token, and a request sent with the old one is answered "OAuth token has been revoked" after the
// old one was revoked. The answer names the token the request carried (Result.SentWith, from the
// request's context): the new token is not signed out, nor held; the same words for the token the
// credential holds end it.
func TestDevyreAReplacedTokensLateRefusalNeverEndsTheNewOne(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	const model = "model-a"
	m, a := newCooldownMonotonicManager(t, model)
	cur, _ := m.GetByID(a.ID)
	ends := time.Now().Add(365 * 24 * time.Hour).UTC().Format(time.RFC3339)
	cur.Metadata = map[string]any{"access_token": "devyre-test-NEW-long-lived", MetadataLongLived: true, "expired": ends, MetadataSignInEndsAt: ends}
	if _, err := m.Update(WithSkipPersist(context.Background()), cur); err != nil {
		t.Fatal(err)
	}
	revoked := &Error{HTTPStatus: http.StatusUnauthorized, Message: `{"type":"error","error":{"type":"authentication_error","message":"OAuth token has been revoked."}}`}
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: model, Error: revoked,
		SentWith: TokenDigest("devyre-test-OLD-long-lived")})
	after, _ := m.GetByID(a.ID)
	if s := SignInListedStatusOf(after, time.Now()); s.State != SignInFine {
		t.Fatalf("after the old token's late 401: listed %q reason=%q, want fine (the new token is current)", s.State, s.Reason)
	}
	if hasEndedSignIn(after) || after.Unavailable || (after.ModelStates[model] != nil && after.ModelStates[model].Unavailable) {
		t.Fatal("the old token's late refusal held the new token")
	}
	// Through the request's context, as the executor notes it.
	ctx := internallogging.WithResponseHeadersHolder(context.Background())
	internallogging.NoteSentWith(ctx, TokenDigest("devyre-test-OLD-long-lived"))
	m.MarkResult(ctx, Result{AuthID: a.ID, Provider: a.Provider, Model: model, Error: revoked})
	if after, _ = m.GetByID(a.ID); hasEndedSignIn(after) {
		t.Fatal("the old token's refusal, noted in the context, ended the new sign-in")
	}
	// The same words for the token it holds end it.
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: model, Error: revoked,
		SentWith: TokenDigest("devyre-test-NEW-long-lived")})
	if after, _ = m.GetByID(a.ID); SignInListedStatusOf(after, time.Now()).State != SignInEnded {
		t.Fatal("the current token's revocation did not end its sign-in")
	}
}

// termsRefusal is Claude's refusal of an account whose owner has not accepted the updated terms,
// as the Claude executor gives it for a long-lived token: the account's, never the request's.
type termsRefusal struct{}

func (termsRefusal) Error() string {
	return `{"type":"error","error":{"type":"invalid_request_error","message":"We've updated our Consumer Terms and Privacy Policy. Please accept them in claude.ai to continue."}}`
}
func (termsRefusal) StatusCode() int            { return http.StatusBadRequest }
func (termsRefusal) DevyreAccountRefusal() bool { return true }

// The attack's finding 2: a long-lived account whose terms wait took turns and failed each. Now
// another account takes the request, this one is held and listed so, a new session goes around
// it, and a request that works lets it go.
func TestDevyreALongLivedTokenRefusedForItsTermsIsHeldAndTheOthersServe(t *testing.T) {
	rig := newTransientRig(t, "terms")
	cur, _ := rig.manager.GetByID(rig.a)
	ends := time.Now().Add(300 * 24 * time.Hour).UTC().Format(time.RFC3339)
	cur.Metadata = map[string]any{"access_token": "devyre-test-long-lived", MetadataLongLived: true, "expired": ends, MetadataSignInEndsAt: ends}
	if _, err := rig.manager.Update(WithSkipPersist(context.Background()), cur); err != nil {
		t.Fatal(err)
	}
	rig.bind("kept")
	rig.executor.queue(rig.a, transientStep{err: termsRefusal{}})
	resp, err := rig.execute(context.Background(), "kept")
	if err != nil || !strings.Contains(string(resp.Payload), rig.b) {
		t.Fatalf("Execute() = %s, %v; want the other account's answer", resp.Payload, err)
	}
	held, _ := rig.manager.GetByID(rig.a)
	since, until := TermsHeldSince(held)
	if since.IsZero() || until.Before(time.Now().Add(termsHold-time.Minute)) {
		t.Fatalf("terms held since %v until %v, want held for about %v", since, until, termsHold)
	}
	before := len(strings.Split(rig.executor.servedBy(), ","))
	if _, err := rig.execute(context.Background(), "new"); err != nil {
		t.Fatal(err)
	}
	if served := strings.Split(rig.executor.servedBy(), ","); len(served) != before+1 || served[len(served)-1] != rig.b {
		t.Fatalf("a new session was served by %v, want the other account alone", served[before:])
	}
	// A request on it that works (the person accepted the terms) lets it go.
	rig.manager.MarkResult(context.Background(), Result{AuthID: rig.a, Provider: "claude", Model: transientTestModel, Success: true})
	released, _ := rig.manager.GetByID(rig.a)
	if since, _ := TermsHeldSince(released); !since.IsZero() || released.Unavailable {
		t.Fatalf("after a request worked: held since %v, unavailable %v", since, released.Unavailable)
	}
}

// A four-week sign-in's terms refusal stays the request's, as before: the server asks such an
// account about its terms itself.
func TestDevyreAFourWeekSignInsTermsRefusalHoldsNothing(t *testing.T) {
	m, renewed := devyreRenewedManager(t, "model-a")
	m.MarkResult(context.Background(), Result{AuthID: renewed.ID, Provider: renewed.Provider, Model: "model-a",
		Error: &Error{HTTPStatus: http.StatusBadRequest, Message: termsRefusal{}.Error()}})
	cur, _ := m.GetByID(renewed.ID)
	if since, _ := TermsHeldSince(cur); !since.IsZero() {
		t.Fatal("a four-week sign-in was held for its terms")
	}
}

// The attack's finding 3: an inference-only token that came with a refresh token is renewed, not
// taken for a long-lived one; it still reads no usage or profile.
func TestDevyreAnInferenceOnlyTokenWithARefreshTokenRenews(t *testing.T) {
	auth := &Auth{Provider: "claude", Metadata: map[string]any{"access_token": "a", "refresh_token": "r", "scope": "user:inference"}}
	if LongLived(auth) || !InferenceOnly(auth) || !RenewsAccessToken(auth) {
		t.Fatalf("long-lived %v, inference-only %v, renewed %v; want renewed, inference-only", LongLived(auth), InferenceOnly(auth), RenewsAccessToken(auth))
	}
}

// An API key's refusal is never taken for a replaced token's: nothing replaces a key, and the key
// the request carried is no access token the credential holds (the live router's limit test met
// a signed-out key's 401 spared so).
func TestDevyreAnAPIKeysRefusalIsNeverAReplacedTokens(t *testing.T) {
	key := &Auth{Provider: "claude", Attributes: map[string]string{"api_key": "sk-test"}}
	if sentWithAnother(key, Result{SentWith: TokenDigest("sk-test")}) {
		t.Fatal("an API key's refusal read as a replaced token's")
	}
	empty := &Auth{Provider: "claude", Metadata: map[string]any{}}
	if sentWithAnother(empty, Result{SentWith: TokenDigest("x")}) {
		t.Fatal("a credential with no access token read a refusal as a replaced token's")
	}
}

// devyreTermsBack moves a held credential's next try to the past, as if its hold had run out with
// no request sent since (every account held: Anvil routes none).
func devyreTermsBack(m *Manager, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.auths[id].devyreLongLived.termsNextTry = time.Now().Add(-time.Second)
}

// The attack's second round, its major (its probe): an account held for its terms, every other one
// held too, is never sent a request, so the router asks itself at the hold's end. Not accepted yet,
// it is held again; any other answer leaves it held and asks again at the next end; accepted, it
// serves again without a restart, and the listing says no more of its terms.
func TestDevyreAnAccountHeldForItsTermsIsAskedAgainAtTheHoldsEnd(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	m, a := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "model-a", "claude-haiku-4-5")
	t.Cleanup(m.devyreStopTermsTries)
	terms := &Error{HTTPStatus: http.StatusBadRequest, Message: termsRefusal{}.Error()}
	var asked []string
	var answer error
	m.devyre.termsAsk = func(_ context.Context, auth *Auth, model string) error {
		asked = append(asked, model+" "+authAccessToken(auth))
		return answer
	}
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: "model-a", Error: terms, SentWith: TokenDigest("devyre-test-long-lived")})
	held, _ := m.GetByID(a.ID)
	since, next := TermsHeldSince(held)
	if since.IsZero() || next.Before(time.Now().Add(termsHold-time.Minute)) {
		t.Fatalf("held since %v, next try %v; want held, asked again in about %v", since, next, termsHold)
	}
	m.mu.Lock()
	armed := m.devyre.termsTries[a.ID] != nil
	m.mu.Unlock()
	if !armed {
		t.Fatal("no try set for the hold's end")
	}

	// Not accepted yet: held again for another termsHold.
	devyreTermsBack(m, a.ID)
	answer = terms
	m.devyreTryTerms(a.ID)
	if len(asked) != 1 || asked[0] != "model-a devyre-test-long-lived" {
		t.Fatalf("asked %v, want one request on the refused model with the account's token", asked)
	}
	again, _ := m.GetByID(a.ID)
	if since2, next2 := TermsHeldSince(again); !since2.Equal(since) || !next2.After(time.Now().Add(termsHold-time.Minute)) {
		t.Fatalf("after the refusal again: held since %v (was %v), next try %v", since2, since, next2)
	}

	// Another answer says nothing of the terms: still held, asked again at the next end.
	devyreTermsBack(m, a.ID)
	answer = &Error{HTTPStatus: http.StatusServiceUnavailable, Message: "overloaded"}
	m.devyreTryTerms(a.ID)
	other, _ := m.GetByID(a.ID)
	if since3, next3 := TermsHeldSince(other); since3.IsZero() || !next3.After(time.Now().Add(termsHold-time.Minute)) {
		t.Fatalf("after another answer: held since %v, next try %v; want held, asked again later", since3, next3)
	}
	m.mu.Lock()
	armed = m.devyre.termsTries[a.ID] != nil
	m.mu.Unlock()
	if !armed {
		t.Fatal("no try set after an answer that said nothing of the terms")
	}

	// Accepted: the request (on the cheapest model, after an answer that said nothing of the terms)
	// works, the hold is let go, and the account serves.
	devyreTermsBack(m, a.ID)
	answer = nil
	m.devyreTryTerms(a.ID)
	if last := asked[len(asked)-1]; last != "claude-haiku-4-5 devyre-test-long-lived" {
		t.Fatalf("asked last %q, want the cheapest model", last)
	}
	served, _ := m.GetByID(a.ID)
	if since4, _ := TermsHeldSince(served); !since4.IsZero() {
		t.Fatal("still held once a request worked")
	}
	if blocked, _, _ := isAuthBlockedForModel(served, "claude-haiku-4-5", time.Now()); blocked {
		t.Fatal("the account does not serve once its terms were accepted")
	}
	// Asked nothing more: no hold, no try.
	m.devyreTryTerms(a.ID)
	if len(asked) != 3 {
		t.Fatalf("asked %d times, want 3", len(asked))
	}
}

// The second round's minor 3: an inference-only sign-in the router renews (a capped life with a
// refresh token) is held for its terms as a long-lived token is: nothing else can ask it either.
func TestDevyreARenewingInferenceOnlySignInIsHeldForItsTerms(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	m, a := newCooldownMonotonicManager(t, "model-a")
	t.Cleanup(m.devyreStopTermsTries)
	cur, _ := m.GetByID(a.ID)
	cur.Metadata = map[string]any{"access_token": "devyre-test-short", "refresh_token": "devyre-test-refresh",
		"expired": time.Now().Add(8 * time.Hour).UTC().Format(time.RFC3339), "scope": "user:inference"}
	if _, err := m.Update(WithSkipPersist(context.Background()), cur); err != nil {
		t.Fatal(err)
	}
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: "model-a",
		Error: &Error{HTTPStatus: http.StatusBadRequest, Message: termsRefusal{}.Error()}, SentWith: TokenDigest("devyre-test-short")})
	held, _ := m.GetByID(a.ID)
	if LongLived(held) || !InferenceOnly(held) {
		t.Fatalf("long-lived %v, inference-only %v; want a renewing inference-only sign-in", LongLived(held), InferenceOnly(held))
	}
	if since, _ := TermsHeldSince(held); since.IsZero() {
		t.Fatal("a renewing inference-only sign-in was not held for its terms")
	}
}

// The attack's second round, its first nit (its probe): a refusal whose request's token is not
// known (a path that keeps no note of it) ends no long-lived sign-in, nor does a late one for a
// replaced token: either may be about a token a new sign-in replaced.
func TestDevyreARefusalWithNoTokenNoteEndsNoSignIn(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	revoked := &Error{HTTPStatus: http.StatusUnauthorized, Message: `{"type":"error","error":{"type":"authentication_error","message":"OAuth token has been revoked."}}`}
	for _, sentWith := range []string{TokenDigest("devyre-test-OLD"), ""} {
		m, a := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "model-a")
		m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: "model-a", Error: revoked, SentWith: sentWith})
		after, _ := m.GetByID(a.ID)
		if state := SignInListedStatusOf(after, time.Now()).State; state == SignInEnded {
			t.Fatalf("a refusal sent with %q ended the sign-in", sentWith)
		}
	}
	// With the token it holds, the same refusal ends it.
	m, a := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "model-a")
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: "model-a", Error: revoked, SentWith: TokenDigest("devyre-test-long-lived")})
	after, _ := m.GetByID(a.ID)
	if state := SignInListedStatusOf(after, time.Now()).State; state != SignInEnded {
		t.Fatalf("its own token's revocation listed %q, want ended", state)
	}
}

// The attack's third round, its major (its probe): an account held for its terms that the person
// turns off while it waits (its try comes and goes meanwhile), accepts the terms, and turns on again
// is held no more: its next request is the question, as after a restart. Before, the hold outlived
// the try, and with every account so, every turn was refused until a restart.
func TestDevyreAnAccountTurnedOffWhileHeldIsAskedByItsNextRequest(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	terms := &Error{HTTPStatus: http.StatusBadRequest, Message: termsRefusal{}.Error()}
	m, a := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "model-a")
	t.Cleanup(m.devyreStopTermsTries)
	asks := 0
	m.devyre.termsAsk = func(_ context.Context, _ *Auth, _ string) error { asks++; return nil }
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: "model-a", Error: terms, SentWith: TokenDigest("devyre-test-long-lived")})
	set := func(disabled bool) {
		cur, _ := m.GetByID(a.ID)
		cur.Disabled = disabled
		cur.Status = map[bool]Status{true: StatusDisabled, false: StatusActive}[disabled]
		if _, err := m.Update(context.Background(), cur); err != nil {
			t.Fatal(err)
		}
	}
	set(true)
	devyreTermsBack(m, a.ID)
	m.devyreTryTerms(a.ID) // the try comes while it is off
	off, _ := m.GetByID(a.ID)
	if since, _ := TermsHeldSince(off); !since.IsZero() || off.Status != StatusDisabled {
		t.Fatalf("off: held since %v, status %v; want the hold let go, still off", since, off.Status)
	}
	set(false)
	after, _ := m.GetByID(a.ID)
	m.mu.Lock()
	armed := m.devyre.termsTries[a.ID] != nil
	m.mu.Unlock()
	blocked, _, _ := isAuthBlockedForModel(after, "model-a", time.Now())
	if since, _ := TermsHeldSince(after); !since.IsZero() || armed || blocked || asks != 0 {
		t.Fatalf("on again: held since %v, a try armed %v, blocked %v, asks %d; want its next request to ask", since, armed, blocked, asks)
	}
}

// The attack's third round, its nit (its probe): an ask that keeps meeting another answer (a refusal
// of the first model alone) asks next on the cheapest model the account serves, never holding it for
// good on one model's account of things; one timer at a time.
func TestDevyreAnAskThatMeetsAnotherAnswerAsksOnTheCheapestModel(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	terms := &Error{HTTPStatus: http.StatusBadRequest, Message: termsRefusal{}.Error()}
	m, a := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "model-a", "claude-haiku-4-5-20251001")
	t.Cleanup(m.devyreStopTermsTries)
	var asked []string
	answer := error(&Error{HTTPStatus: http.StatusBadRequest, Message: `{"type":"error","error":{"type":"invalid_request_error","message":"model: this model needs another request shape"}}`})
	m.devyre.termsAsk = func(_ context.Context, _ *Auth, model string) error { asked = append(asked, model); return answer }
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: "model-a", Error: terms, SentWith: TokenDigest("devyre-test-long-lived")})
	for round := 0; round < 2; round++ {
		devyreTermsBack(m, a.ID)
		m.devyreTryTerms(a.ID)
	}
	if len(asked) != 2 || asked[0] != "model-a" || asked[1] != "claude-haiku-4-5-20251001" {
		t.Fatalf("asked on %v, want the refused model, then the cheapest the account serves", asked)
	}
	// It serves on the cheapest one: the hold is let go.
	answer = nil
	devyreTermsBack(m, a.ID)
	m.devyreTryTerms(a.ID)
	served, _ := m.GetByID(a.ID)
	m.mu.Lock()
	timers := len(m.devyre.termsTries)
	m.mu.Unlock()
	if since, _ := TermsHeldSince(served); !since.IsZero() || timers != 0 {
		t.Fatalf("held since %v with %d timers once the cheapest model served", since, timers)
	}
}

// The attack's third round, its restart probe: since when the API has refused a long-lived token is
// kept in its file, so after a restart (which forgets the refusals counted in memory) it is still
// listed refused since then, and its next refusal counts from then; a request that works clears it.
func TestDevyreARefusalsStartIsKeptAcrossARestart(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	refused := &Error{HTTPStatus: http.StatusUnauthorized, Message: `{"type":"error","error":{"type":"authentication_error","message":"OAuth access token is invalid."}}`}
	m, a := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "model-a")
	refuse := func() {
		m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: "model-a", Error: refused, SentWith: TokenDigest("devyre-test-long-lived")})
	}
	// One refusal is a passing one: nothing is kept (the attack's fourth round, its scenario B: one
	// 401, the app closed overnight, listed "still refuses" at once in the morning).
	refuse()
	once, _ := m.GetByID(a.ID)
	if _, kept := APIRefusedSince(once); kept {
		t.Fatal("one refusal was kept in the file")
	}
	// The second try, ten minutes on: refusing, its start kept.
	m.mu.Lock()
	m.auths[a.ID].devyreAPIRefused.at = time.Now().Add(-apiRefusalTryGap - time.Second)
	m.mu.Unlock()
	refuse()
	first, _ := m.GetByID(a.ID)
	kept, ok := APIRefusedSince(first)
	if !ok || !kept.Equal(once.devyreAPIRefused.since.UTC().Truncate(time.Second)) {
		t.Fatalf("kept %v (%v), want the first refusal's start", kept, ok)
	}
	// A restart: the file's metadata, nothing in memory.
	again, b := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "model-a")
	cur, _ := again.GetByID(b.ID)
	cur.Metadata[MetadataAPIRefusedSince] = first.Metadata[MetadataAPIRefusedSince]
	if _, err := again.Update(WithSkipPersist(context.Background()), cur); err != nil {
		t.Fatal(err)
	}
	restarted, _ := again.GetByID(b.ID)
	if listed := SignInListedStatusAcrossRestarts(restarted, time.Now()); listed.State != SignInRefusing || !listed.Since.Equal(kept) {
		t.Fatalf("listed after a restart %+v, want refusing since %v", listed, kept)
	}
	if routed := SignInListedStatusOf(restarted, time.Now()); routed.State != SignInFine {
		t.Fatalf("routing reads %+v after a restart, want it tried as before", routed)
	}
	// Its next refusal counts from the kept start.
	again.MarkResult(context.Background(), Result{AuthID: b.ID, Provider: b.Provider, Model: "model-a", Error: refused, SentWith: TokenDigest("devyre-test-long-lived")})
	after, _ := again.GetByID(b.ID)
	if after.devyreAPIRefused.since != kept {
		t.Fatalf("refused since %v after a restart, want the kept %v", after.devyreAPIRefused.since, kept)
	}
	// A request that works clears it.
	again.MarkResult(context.Background(), Result{AuthID: b.ID, Provider: b.Provider, Model: "model-a", Success: true})
	served, _ := again.GetByID(b.ID)
	if _, still := APIRefusedSince(served); still {
		t.Fatal("still kept once a request worked")
	}
	if listed := SignInListedStatusAcrossRestarts(served, time.Now()); listed.State != SignInFine {
		t.Fatalf("listed %+v once a request worked, want fine", listed)
	}
}

// The attack's fourth round, its major: a hold's timer runs on the monotonic clock, which stops while
// a Mac sleeps, so after a wake it fires late by the sleep's length. The minute tick asks a hold due
// by the wall clock instead: within a minute of the wake, once, and not before it is due.
func TestDevyreAHoldDueByTheWallClockIsAskedAtTheTickAfterASleep(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	terms := &Error{HTTPStatus: http.StatusBadRequest, Message: termsRefusal{}.Error()}
	m, a := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "model-a")
	t.Cleanup(m.devyreStopTermsTries)
	asked := make(chan string, 4)
	m.devyre.termsAsk = func(_ context.Context, _ *Auth, model string) error { asked <- model; return nil }
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: "model-a", Error: terms, SentWith: TokenDigest("devyre-test-long-lived")})
	// Before its end by the wall clock: nothing asked.
	m.DevyreAskDueTerms(time.Now())
	select {
	case model := <-asked:
		t.Fatalf("asked on %q before the hold's end", model)
	case <-time.After(100 * time.Millisecond):
	}
	// A wake after a sleep longer than the hold: the wall clock is past its end, while its timer, on
	// the monotonic clock that stopped, has yet to fire. The tick asks, once though it ticks twice.
	woke := time.Now().Add(termsHold + time.Minute).Round(0)
	m.DevyreAskDueTerms(woke)
	m.DevyreAskDueTerms(woke)
	select {
	case model := <-asked:
		if model != "model-a" {
			t.Fatalf("asked on %q, want the refused model", model)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the tick after a wake asked nothing")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		served, _ := m.GetByID(a.ID)
		if since, _ := TermsHeldSince(served); since.IsZero() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the hold was not let go once the ask worked")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case model := <-asked:
		t.Fatalf("asked twice (%q)", model)
	case <-time.After(100 * time.Millisecond):
	}
	m.mu.Lock()
	timers := len(m.devyre.termsTries)
	m.mu.Unlock()
	if timers != 0 {
		t.Fatalf("%d timers left once the hold was let go", timers)
	}
}

// The attack's fifth round (its probe): the wall clock stepped back an hour while a hold waits, its
// next try an hour ahead by the wall clock and already past by the monotonic one. The try finds it
// not due and arms itself again by the wall-clock remainder, as it checks it: once, not over and
// over (it re-armed 47,549 times in a second before, each time taking the manager's lock).
func TestDevyreAHoldAfterTheClockSteppedBackArmsOnce(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	terms := &Error{HTTPStatus: http.StatusBadRequest, Message: termsRefusal{}.Error()}
	m, a := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), "model-a")
	t.Cleanup(m.devyreStopTermsTries)
	asks := 0
	m.devyre.termsAsk = func(context.Context, *Auth, string) error { asks++; return nil }
	m.MarkResult(context.Background(), Result{AuthID: a.ID, Provider: a.Provider, Model: "model-a", Error: terms, SentWith: TokenDigest("devyre-test-long-lived")})

	// A time an hour ahead by the wall clock and a second behind by the monotonic one, as a step
	// back leaves the hold's next try (Go's Time keeps both readings; set here as the step would).
	type timeLayout struct {
		wall uint64
		ext  int64
		loc  unsafe.Pointer
	}
	now := time.Now()
	next := now.Add(time.Hour)
	(*timeLayout)(unsafe.Pointer(&next)).ext = (*timeLayout)(unsafe.Pointer(&now)).ext - int64(time.Second)
	if !next.Round(0).After(time.Now().Round(0)) || time.Until(next) > 0 {
		t.Fatalf("could not build the stepped time: wall ahead %v, monotonic remainder %v", next.Round(0).After(time.Now().Round(0)), time.Until(next))
	}
	m.mu.Lock()
	m.auths[a.ID].devyreLongLived.termsNextTry = next
	m.mu.Unlock()

	m.devyreTryTerms(a.ID) // the hold's timer firing at its monotonic end
	seen := map[*time.Timer]bool{}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		if timer := m.devyre.termsTries[a.ID]; timer != nil {
			seen[timer] = true
		}
		m.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	if len(seen) != 1 || asks != 0 {
		t.Fatalf("%d timers armed and %d asks in 300 ms, want one timer waiting for the wall clock", len(seen), asks)
	}
}

// Round 5 of Anvil's convenience audit, finding 4: the API's end of a long-lived token is said
// where it happens, with its step and the API's answer, once.
func TestDevyreALongLivedTokensEndSaysWhyInTheLog(t *testing.T) {
	saved := make(log.LevelHooks)
	for level, hooks := range log.StandardLogger().Hooks {
		saved[level] = append([]log.Hook(nil), hooks...)
	}
	hook := logtest.NewLocal(log.StandardLogger())
	level := log.GetLevel()
	log.SetLevel(log.InfoLevel)
	t.Cleanup(func() {
		log.SetLevel(level)
		log.StandardLogger().ReplaceHooks(saved)
	})
	const model = "model-a"
	m, long := devyreLongLivedManager(t, time.Now().Add(300*24*time.Hour), model)
	body := `{"type":"error","error":{"type":"authentication_error","message":"OAuth token has been revoked. Please obtain a new token."}}`
	for range 2 {
		m.MarkResult(context.Background(), Result{AuthID: long.ID, Provider: long.Provider, Model: model, Error: &Error{HTTPStatus: http.StatusUnauthorized, Message: body}, SentWith: TokenDigest("devyre-test-long-lived")})
	}
	var said []*log.Entry
	for _, entry := range hook.AllEntries() {
		if strings.Contains(entry.Message, "the API ended its long-lived token") {
			said = append(said, entry)
		}
	}
	if len(said) != 1 {
		t.Fatalf("said %d times, want once", len(said))
	}
	fields := said[0].Data
	if fields["step"] != "request" || fields["reason"] != string(tokenrefresh.KindRevoked) || fields["to"] == nil ||
		!strings.Contains(fmt.Sprint(fields["answer"]), "OAuth token has been revoked") {
		t.Fatalf("fields %v, want the step, why and the API's answer", fields)
	}
	if strings.Contains(said[0].Message, "devyre-test-long-lived") {
		t.Fatal("the line names the token")
	}
}
