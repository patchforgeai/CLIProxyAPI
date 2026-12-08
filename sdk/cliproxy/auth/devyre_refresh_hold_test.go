package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
)

// devyre: a 429 at the token endpoint, as the router meets it through the one refresh policy
// (tokenrefresh), for every provider whose refresh goes through it (round 16 of Anvil's convenience
// audit, A2): its Retry-After honoured up to an hour for the provider's hold and each account's
// next try, a minute doubling where it says none, and never an access token run out untried.

// tokenEndpointExecutor refreshes through tokenrefresh, as Claude's and ChatGPT's executors do,
// against a token endpoint of the test's (a loopback server).
type tokenEndpointExecutor struct {
	schedulerProviderTestExecutor
	endpoint string
}

func (e *tokenEndpointExecutor) Refresh(ctx context.Context, auth *Auth) (*Auth, error) {
	answer, err := tokenrefresh.Refresh(ctx, tokenrefresh.Exchange{
		Provider:     auth.Provider,
		Account:      auth.SignInIndex(),
		RefreshToken: authRefreshToken(auth),
		Send: func(ctx context.Context) (*http.Response, error) {
			request, errRequest := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, strings.NewReader("grant_type=refresh_token"))
			if errRequest != nil {
				return nil, errRequest
			}
			return http.DefaultClient.Do(request)
		},
	})
	if err != nil {
		return nil, err
	}
	auth.Metadata["access_token"] = answer.AccessToken
	auth.Metadata["refresh_token"] = answer.RefreshToken
	auth.Metadata["expired"] = answer.ExpiresAt().Format(time.RFC3339)
	return auth, nil
}

// tokenEndpoint answers each refresh as answer says, counting them.
type tokenEndpoint struct {
	calls  atomic.Int32
	mu     sync.Mutex
	answer func(w http.ResponseWriter)
	server *httptest.Server
}

func newTokenEndpoint(t *testing.T, answer func(w http.ResponseWriter)) *tokenEndpoint {
	t.Helper()
	endpoint := &tokenEndpoint{answer: answer}
	endpoint.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		endpoint.calls.Add(1)
		endpoint.mu.Lock()
		answer := endpoint.answer
		endpoint.mu.Unlock()
		answer(w)
	}))
	t.Cleanup(endpoint.server.Close)
	return endpoint
}

func (e *tokenEndpoint) answerWith(answer func(w http.ResponseWriter)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.answer = answer
}

func limitedFor(retryAfter string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"type":"rate_limit_error","message":"Rate limited"}}`))
	}
}

func refreshedTokens(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"access_token":"fresh-access","refresh_token":"fresh-refresh","expires_in":28800}`))
}

// holdTestManager is a manager whose Claude accounts (accessLeft each: how long its access token
// has left) refresh at endpoint through tokenrefresh.
func holdTestManager(t *testing.T, endpoint *tokenEndpoint, accessLeft ...time.Duration) (*Manager, []string) {
	t.Helper()
	tokenrefresh.Reset()
	t.Cleanup(tokenrefresh.Reset)
	manager := NewManager(&savingStore{}, &RoundRobinSelector{}, nil)
	manager.RegisterExecutor(&tokenEndpointExecutor{schedulerProviderTestExecutor: schedulerProviderTestExecutor{provider: "claude"}, endpoint: endpoint.server.URL})
	ids := make([]string, 0, len(accessLeft))
	for i, left := range accessLeft {
		id := fmt.Sprintf("claude-hold-%d@example.com.json", i+1)
		auth := &Auth{
			ID:       id,
			Provider: "claude",
			Status:   StatusActive,
			Metadata: map[string]any{
				"type":          "claude",
				"email":         fmt.Sprintf("hold-%d@example.com", i+1),
				"access_token":  fmt.Sprintf("access-%d", i+1),
				"refresh_token": fmt.Sprintf("refresh-%d", i+1),
				"expired":       time.Now().Add(left).Format(time.RFC3339),
			},
		}
		if _, err := manager.Register(context.Background(), auth); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return manager, ids
}

// Three accounts due at once, the token endpoint answering `429 Retry-After: 1800`: none of them
// reaches it again for half an hour (before, each asked again after five minutes, spending the
// limit it waited out), and each stays retrying, never signed out, its access token serving.
func TestDevyreThreeDueAccountsWaitOutAHalfHourRetryAfter(t *testing.T) {
	endpoint := newTokenEndpoint(t, limitedFor("1800"))
	manager, ids := holdTestManager(t, endpoint, 3*time.Hour, 3*time.Hour, 3*time.Hour)
	start := time.Now()
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			manager.refreshAuth(context.Background(), id)
		}()
	}
	wg.Wait()
	// At most two refreshes of a provider at once: those two may each have met the 429; the rest
	// waited for the hold it put on the provider, sending nothing.
	asked := endpoint.calls.Load()
	if asked < 1 || asked > 2 {
		t.Fatalf("the token endpoint was asked %d times, want once or twice", asked)
	}
	if until := tokenrefresh.HeldUntil("claude"); until.Before(start.Add(30*time.Minute - time.Second)) {
		t.Fatalf("Claude's refreshes are held until %s, want half an hour from %s", until, start)
	}
	for _, id := range ids {
		got := currentAuth(t, manager, id)
		status := SignInStatusOf(got)
		if status.State != SignInRetrying || status.Reason != tokenrefresh.KindRateLimited {
			t.Fatalf("%s: sign-in %+v, want retrying (rate_limited)", id, status)
		}
		if got.Unavailable || hasEndedSignIn(got) || hasUnauthorizedAuthFailure(got) {
			t.Fatalf("%s: unavailable %t, ended %t: a 429 took a working account out", id, got.Unavailable, hasEndedSignIn(got))
		}
		if wait := got.NextRefreshAfter.Sub(start); wait < 30*time.Minute-2*time.Second || wait > 30*time.Minute+2*time.Second {
			t.Fatalf("%s: next try in %s, want half an hour", id, wait)
		}
		// The refresh loop finds none of them due before then.
		for _, at := range []time.Duration{5*time.Minute + time.Second, 29 * time.Minute} {
			if next, scheduled := nextRefreshCheckAt(start.Add(at), got, refreshCheckInterval); !scheduled || !next.After(start.Add(at)) {
				t.Fatalf("%s: due at +%s (next %s)", id, at, next)
			}
		}
	}
	// A refresh asked meanwhile (a request's 401) sends nothing either.
	for _, id := range ids {
		manager.refreshAuth(context.Background(), id)
		if status := SignInStatusOf(currentAuth(t, manager, id)); status.State != SignInRetrying {
			t.Fatalf("%s after a refresh within the hold: %+v, want retrying", id, status)
		}
	}
	if got := endpoint.calls.Load(); got != asked {
		t.Fatalf("the token endpoint was asked %d more times within the half hour", got-asked)
	}
}

// A hold never runs an access token out untried: an account whose access token ends within the
// provider's hold is tried once more LastTryLead before it ends, through the hold; that try
// answered, it is fine again; answered 429 again, it waits as told and is retrying, never signed
// out.
func TestDevyreAHoldNeverRunsAnAccessTokenOutUntried(t *testing.T) {
	endpoint := newTokenEndpoint(t, limitedFor("3600"))
	manager, ids := holdTestManager(t, endpoint, 3*time.Hour, 10*time.Minute, 10*time.Minute)
	other, ending, endingToo := ids[0], ids[1], ids[2]
	manager.refreshAuth(context.Background(), other)
	if endpoint.calls.Load() != 1 {
		t.Fatal("the first refresh did not reach the token endpoint")
	}

	// Held, its next try is its last before its access token ends, not the hour's end.
	for _, id := range []string{ending, endingToo} {
		manager.refreshAuth(context.Background(), id)
		got := currentAuth(t, manager, id)
		expiry, _ := got.AccessTokenExpirationTime()
		if want := expiry.Add(-tokenrefresh.LastTryLead); !got.NextRefreshAfter.Equal(want) {
			t.Fatalf("%s: next try at %s, want its last try at %s", id, got.NextRefreshAfter, want)
		}
		if status := SignInStatusOf(got); status.State != SignInRetrying || got.Unavailable {
			t.Fatalf("%s: sign-in %+v, unavailable %t, want retrying and serving", id, status, got.Unavailable)
		}
	}
	if endpoint.calls.Load() != 1 {
		t.Fatal("a held refresh reached the token endpoint")
	}

	// Its last try comes: its access token ends within LastTryLead. It goes through the hold.
	lastTry := func(id string) {
		manager.mu.Lock()
		manager.auths[id].Metadata["expired"] = time.Now().Add(90 * time.Second).Format(time.RFC3339)
		manager.mu.Unlock()
		manager.refreshAuth(context.Background(), id)
	}
	endpoint.answerWith(refreshedTokens)
	lastTry(ending)
	if endpoint.calls.Load() != 2 {
		t.Fatal("the last try before the access token ends was held")
	}
	if status := SignInStatusOf(currentAuth(t, manager, ending)); status.State != SignInFine {
		t.Fatalf("after its last try worked: %+v, want fine", status)
	}

	// Refused again, as a 429: it waits the hour it is told, its access token running out, and is
	// retrying, never ended.
	endpoint.answerWith(limitedFor("3600"))
	before := time.Now()
	lastTry(endingToo)
	if endpoint.calls.Load() != 3 {
		t.Fatal("the second account's last try was held")
	}
	got := currentAuth(t, manager, endingToo)
	status := SignInStatusOf(got)
	if status.State != SignInRetrying || status.Reason != tokenrefresh.KindRateLimited || hasEndedSignIn(got) || hasUnauthorizedAuthFailure(got) {
		t.Fatalf("a last try answered 429: %+v, want retrying (rate_limited)", status)
	}
	if wait := got.NextRefreshAfter.Sub(before); wait < time.Hour-2*time.Second || wait > time.Hour+2*time.Second {
		t.Fatalf("after a last try answered 429: next try in %s, want the hour it was told", wait)
	}
}

// Where no Retry-After is known (a provider whose refresh tokenrefresh does not send), a 429
// waits a minute, doubling with each failure in a row, up to an hour; a known one is honoured up
// to an hour, at least a minute.
func TestDevyreARateLimitWaitsAsToldOrAMinuteDoubling(t *testing.T) {
	limited := func(wait time.Duration) refreshOutcome {
		return refreshOutcome{kind: tokenrefresh.KindRateLimited, wait: wait}
	}
	for failures, want := range map[int]time.Duration{1: time.Minute, 2: 2 * time.Minute, 3: 4 * time.Minute, 6: 32 * time.Minute, 7: time.Hour, 20: time.Hour} {
		if got := passingRefreshBackoff(limited(0), failures); got != want {
			t.Fatalf("failure %d without a Retry-After waits %s, want %s", failures, got, want)
		}
	}
	for said, want := range map[time.Duration]time.Duration{5 * time.Second: time.Minute, 30 * time.Minute: 30 * time.Minute, 2 * time.Hour: time.Hour} {
		if got := passingRefreshBackoff(limited(said), 4); got != want {
			t.Fatalf("a Retry-After of %s waits %s, want %s", said, got, want)
		}
	}
}

// The next try never runs an access token out untried: LastTryLead before it ends at the latest,
// unless that moment has passed (the failure was that last try): a 429's wait then stands, and any
// other failure is tried as the token ends, as before.
func TestDevyreTheNextTryComesBeforeTheAccessTokenEnds(t *testing.T) {
	now := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		next    time.Duration
		ends    time.Duration
		kind    tokenrefresh.Kind
		wantsAt time.Duration
	}{
		{"before its last try", 5 * time.Minute, time.Hour, tokenrefresh.KindRateLimited, 5 * time.Minute},
		{"a hold past its end", 30 * time.Minute, 10 * time.Minute, tokenrefresh.KindRateLimited, 8 * time.Minute},
		{"a 5xx past its end", 5 * time.Minute, 4 * time.Minute, tokenrefresh.KindServer, 2 * time.Minute},
		{"its last try was refused 429", time.Hour, time.Minute, tokenrefresh.KindRateLimited, time.Hour},
		{"its last try met a 5xx", 5 * time.Minute, time.Minute, tokenrefresh.KindServer, time.Minute},
	}
	for _, c := range cases {
		if got := nextTryBeforeEnd(now.Add(c.next), now.Add(c.ends), now, c.kind); !got.Equal(now.Add(c.wantsAt)) {
			t.Fatalf("%s: next try at +%s, want +%s", c.name, got.Sub(now), c.wantsAt)
		}
	}
}

// lostAnswer answers a refresh's request with a 200 that carries no access token: an answer
// that cannot be read, which may have rotated the token (tokenrefresh.KindLost).
func lostAnswer(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{}`))
}

// A lost answer's token is tried again while the provider may still take it (round 17 of Anvil's
// convenience audit, A3's review): the next try after a 429 of an hour on its retry comes within
// tokenrefresh.LostAnswerTriesBy of the lost answer, not the hour's end (before, about 65 minutes
// after it, where ChatGPT's while for a spent token is about an hour by OpenAI's word), and it goes
// through the provider's hold. A provider that takes the spent token there answers it, and the
// sign-in is fine again.
func TestDevyreALostAnswersTokenIsTriedAgainWithinItsWhile(t *testing.T) {
	endpoint := newTokenEndpoint(t, lostAnswer)
	manager, ids := holdTestManager(t, endpoint, -time.Hour)
	id := ids[0]

	lostAt := time.Now()
	manager.refreshAuth(context.Background(), id)
	got := currentAuth(t, manager, id)
	if status := SignInStatusOf(got); status.State != SignInRetrying || status.Reason != tokenrefresh.KindLost {
		t.Fatalf("after the lost answer: %+v, want retrying (lost)", status)
	}
	if wait := got.NextRefreshAfter.Sub(lostAt); wait < refreshFailureBackoff-2*time.Second || wait > refreshFailureBackoff+2*time.Second {
		t.Fatalf("after the lost answer: next try in %s, want %s", wait, refreshFailureBackoff)
	}

	// Its next try meets a 429 that asks for an hour: the try after it comes by the lost answer's
	// while, LastTryLead before it ends, not an hour on.
	endpoint.answerWith(limitedFor("3600"))
	manager.refreshAuth(context.Background(), id)
	if endpoint.calls.Load() != 2 {
		t.Fatalf("the token endpoint was asked %d times, want twice", endpoint.calls.Load())
	}
	got = currentAuth(t, manager, id)
	if status := SignInStatusOf(got); status.State != SignInRetrying || status.Reason != tokenrefresh.KindRateLimited || hasEndedSignIn(got) {
		t.Fatalf("after the 429: %+v, want retrying (rate_limited)", status)
	}
	if latest := lostAt.Add(tokenrefresh.LostAnswerTriesBy - tokenrefresh.LastTryLead + 2*time.Second); got.NextRefreshAfter.After(latest) {
		t.Fatalf("after the 429: next try %s after the lost answer, want by %s", got.NextRefreshAfter.Sub(lostAt), tokenrefresh.LostAnswerTriesBy-tokenrefresh.LastTryLead)
	}

	// That try comes, the provider's hold still on: it goes through it, and the provider, taking
	// the spent token within its while, answers.
	manager.mu.Lock()
	manager.auths[id].devyreSignIn.lostAt = time.Now().Add(-(tokenrefresh.LostAnswerTriesBy - 90*time.Second))
	manager.auths[id].NextRefreshAfter = time.Now().Add(-time.Second)
	manager.mu.Unlock()
	if tokenrefresh.HeldUntil("claude").IsZero() {
		t.Fatal("the 429's hour no longer holds the provider")
	}
	endpoint.answerWith(refreshedTokens)
	manager.refreshAuth(context.Background(), id)
	if endpoint.calls.Load() != 3 {
		t.Fatal("the lost answer's last try within its while was held")
	}
	if status := SignInStatusOf(currentAuth(t, manager, id)); status.State != SignInFine {
		t.Fatalf("after its last try within the while worked: %+v, want fine", status)
	}
}
