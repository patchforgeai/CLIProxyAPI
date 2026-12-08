package tokenrefresh

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestMain(m *testing.M) {
	replayWait = func(int) time.Duration { return 0 }
	m.Run()
}

func answerWith(status int, body string, header http.Header) func(context.Context) (*http.Response, error) {
	return func(context.Context) (*http.Response, error) {
		if header == nil {
			header = make(http.Header)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: header}, nil
	}
}

func refreshOnce(t *testing.T, provider string, send func(context.Context) (*http.Response, error)) (*Answer, *Failure, int32) {
	t.Helper()
	var calls int32
	answer, err := Refresh(context.Background(), Exchange{
		Provider:     provider,
		Account:      "account.json",
		RefreshToken: "rt-" + t.Name(),
		Send: func(ctx context.Context) (*http.Response, error) {
			atomic.AddInt32(&calls, 1)
			return send(ctx)
		},
	})
	if err == nil {
		return answer, nil, calls
	}
	failure, ok := AsFailure(err)
	if !ok {
		t.Fatalf("Refresh() error = %v, want a *Failure", err)
	}
	return nil, failure, calls
}

// Each answer the providers give, as Claude Code 2.1.332 and Codex 0.162.1 name them, and what
// it means for the sign-in.
func TestAnswersSayWhatTheyMeanForTheSignIn(t *testing.T) {
	cases := []struct {
		name     string
		provider string
		status   int
		body     string
		header   http.Header
		want     Kind
		terminal bool
		calls    int32
	}{
		{"claude's time limit", "claude", 400, `{"error":"invalid_grant","error_description":"Refresh token expired"}`, nil, KindEnded, true, 1},
		{"claude's spent token", "claude", 400, `{"error":"invalid_grant","error_description":"Refresh token not found or invalid"}`, nil, KindRefused, true, 1},
		{"claude's account without an organization", "claude", 400, `{"error":"invalid_grant","error_description":"No organization associated with this token"}`, nil, KindRefused, true, 1},
		{"claude's account on hold", "claude", 403, `{"error":"access_denied","error_description":"account_on_hold","error_uri":"https://claude.ai/restricted"}`, nil, KindOnHold, true, 1},
		{"openai's time limit", "codex", 401, `{"error":{"message":"Your refresh token has expired.","type":"invalid_request_error","code":"refresh_token_expired"}}`, nil, KindEnded, true, 1},
		{"openai's spent token", "codex", 401, `{"error":{"code":"refresh_token_reused","message":"already used"}}`, nil, KindReused, true, 1},
		{"openai's spent token, flat", "codex", 400, `{"error":"invalid_grant","code":"refresh_token_reused"}`, nil, KindReused, true, 1},
		{"openai's revoked sign-in", "codex", 401, `{"error":{"code":"refresh_token_invalidated"}}`, nil, KindRevoked, true, 1},
		{"openai's 401 invalid_grant", "codex", 401, `{"error":"invalid_grant","error_description":"Unknown or invalid refresh token."}`, nil, KindRefused, true, 1},
		// Round 18 of Anvil's convenience audit, F7: a 401 from OpenAI's token endpoint that names
		// no end of the token passes, as Claude's does. Codex reads every 401 as the end, which an
		// incident at that endpoint would make every ChatGPT account's on every computer.
		{"a 401 that names nothing, from OpenAI", "codex", 401, `{"error":{"message":"Unauthorized"}}`, nil, KindRejected, false, 1},
		{"an empty 401, from OpenAI's endpoint", "codex", 401, ``, nil, KindRejected, false, 1},
		{"a 401 with a code that names no end, from OpenAI", "codex", 401, `{"error":{"code":"unauthorized","message":"Could not validate the request"}}`, nil, KindRejected, false, 1},
		{"an edge proxy's 401 page, before OpenAI's endpoint", "codex", 401, `<html><body>401 Authorization Required</body></html>`, nil, KindRejected, false, 1},
		// Claude Code reads a 401 as a dead token only with an invalid_grant.
		{"an empty 401, from Claude's endpoint", "claude", 401, ``, nil, KindRejected, false, 1},
		{"an edge proxy's 401 page", "claude", 401, `<html><body>401 Authorization Required</body></html>`, nil, KindRejected, false, 1},
		{"an API error's 401", "claude", 401, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`, nil, KindRejected, false, 1},
		{"claude's 401 invalid_grant", "claude", 401, `{"error":"invalid_grant","error_description":"Refresh token not found or invalid"}`, nil, KindRefused, true, 1},
		// A 429 is a 429, whatever its body names.
		{"a 429 that says invalid_grant", "claude", 429, `{"error":"invalid_grant"}`, nil, KindRateLimited, false, 1},
		{"a 429 that names an OpenAI end", "codex", 429, `{"error":{"code":"refresh_token_expired"}}`, nil, KindRateLimited, false, 1},
		{"a 429", "claude", 429, `{"error":"rate_limited"}`, http.Header{"Retry-After": []string{"60"}}, KindRateLimited, false, 1},
		{"a 503, replayed", "claude", 503, `{"error":"overloaded"}`, nil, KindServer, false, attempts},
		{"cloudflare's challenge", "claude", 403, `<html><head><title>Just a moment...</title></head><body>cloudflare challenge-platform</body></html>`, nil, KindBlocked, false, 1},
		{"cloudflare's challenge on a 503", "codex", 503, `<html>Just a moment... cloudflare</html>`, http.Header{"Cf-Mitigated": []string{"challenge"}}, KindBlocked, false, 1},
		{"another 400", "claude", 400, `{"error":"invalid_request","error_description":"bad body"}`, nil, KindRejected, false, 1},
		// Round 14 of Anvil's convenience audit, A/B's F2: a 403 of the endpoint's own was read as
		// Cloudflare's page, and an app said "sent a check page" of a disabled organization.
		{"a 403 of the endpoint's own", "claude", 403, `{"type":"error","error":{"type":"permission_error","message":"This organization has been disabled."}}`, nil, KindForbidden, false, 1},
		{"an empty 403", "claude", 403, ``, nil, KindForbidden, false, 1},
		// Anvil's round 15 of the convenience audit, A1: a proxy's or a captive portal's own 403
		// page in place of the endpoint's answer read as the provider refusing access, its run
		// offering a sign-in after six hours. It passes, as Cloudflare's page does.
		{"a proxy's 403 page", "claude", 403, `<html><head><title>Access Denied</title></head><body><h1>Access Denied</h1><p>The request was blocked by your organization's web policy.</p></body></html>`, nil, KindBlocked, false, 1},
		{"a captive portal's 403 in text", "codex", 403, `Forbidden: sign in to the network to continue`, nil, KindBlocked, false, 1},
		// And Anthropic's words for a token ended at the token endpoint end the sign-in, as the
		// API's do of a long-lived token: before, they were retried every five minutes for good.
		{"claude's revoked token, a 401", "claude", 401, `{"type":"error","error":{"type":"authentication_error","message":"OAuth token has been revoked. Please obtain a new token."}}`, nil, KindRevoked, true, 1},
		{"claude's revoked token, a 403", "claude", 403, `{"type":"error","error":{"type":"permission_error","message":"OAuth token has been revoked."}}`, nil, KindRevoked, true, 1},
		{"claude's revoked grant", "claude", 400, `{"error":"invalid_grant","error_description":"OAuth token has been revoked"}`, nil, KindRevoked, true, 1},
		{"claude's organization's access revoked", "claude", 403, `{"error":{"type":"permission_error","message":"Your organization access has been revoked."}}`, nil, KindRevoked, true, 1},
		{"claude's expired token", "claude", 401, `{"type":"error","error":{"type":"authentication_error","message":"OAuth token has expired."}}`, nil, KindEnded, true, 1},
		// A 429 or a 5xx is what it is, whatever its words.
		{"a 429 that says revoked", "claude", 429, `{"error":{"message":"OAuth token has been revoked"}}`, nil, KindRateLimited, false, 1},
		{"a 408", "claude", 408, `{"error":"timeout"}`, nil, KindRejected, false, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			Reset()
			t.Cleanup(Reset)
			_, failure, calls := refreshOnce(t, tc.provider, answerWith(tc.status, tc.body, tc.header))
			if failure == nil {
				t.Fatal("Refresh() succeeded, want a failure")
			}
			if failure.Kind != tc.want || failure.Kind.Terminal() != tc.terminal {
				t.Fatalf("kind = %s (terminal %t), want %s (terminal %t); answer %q", failure.Kind, failure.Kind.Terminal(), tc.want, tc.terminal, failure.Answer())
			}
			if calls != tc.calls || failure.Attempts != int(tc.calls) {
				t.Fatalf("requests = %d (attempts %d), want %d", calls, failure.Attempts, tc.calls)
			}
			if failure.StatusCode() != tc.status {
				t.Fatalf("status = %d, want %d", failure.StatusCode(), tc.status)
			}
		})
	}
}

// Only the endpoint's own 4xx refusal, never a 408 or a 429, nor Cloudflare's page, counts toward a
// run of the same refusal (Kind.Refuses).
func TestOnlyTheEndpointsOwnRefusalRefusesTheRefresh(t *testing.T) {
	cases := []struct {
		kind   Kind
		status int
		want   bool
	}{
		{KindRejected, 400, true},
		{KindRejected, 401, true},
		{KindForbidden, 403, true},
		{KindRejected, 404, true},
		{KindRejected, 408, false},
		{KindRateLimited, 429, false},
		{KindRejected, 429, false},
		{KindBlocked, 403, false},
		{KindServer, 503, false},
		{KindLost, 0, false},
		{KindRefused, 400, false},
		{KindRejected, 0, false},
	}
	for _, tc := range cases {
		if got := tc.kind.Refuses(tc.status); got != tc.want {
			t.Errorf("%s with %d refuses the refresh: %t, want %t", tc.kind, tc.status, got, tc.want)
		}
	}
}

func TestTheConductorsClassifiersStillReadTheText(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	_, failure, _ := refreshOnce(t, "claude", answerWith(400, `{"error":"invalid_grant","error_description":"Refresh token expired"}`, nil))
	if text := failure.Error(); !strings.Contains(text, "status 400") || !strings.Contains(text, "invalid_grant") || !strings.Contains(text, "Refresh token expired") {
		t.Fatalf("Error() = %q, want the status, the code and the description", text)
	}
	_, failure, _ = refreshOnce(t, "codex", answerWith(401, `{"error":{"code":"refresh_token_reused"}}`, nil))
	if text := failure.Error(); !strings.Contains(text, "status 401") || !strings.Contains(text, "refresh_token_reused") {
		t.Fatalf("Error() = %q, want status 401 and the code", text)
	}
}

func TestAPageInPlaceOfAnAnswerIsShortInTheLog(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	page := "<html>" + strings.Repeat("x ", 5000) + "</html>"
	_, failure, _ := refreshOnce(t, "claude", answerWith(502, page, nil))
	if len(failure.Excerpt) > maxExcerpt+len("…") {
		t.Fatalf("excerpt is %d bytes, want at most %d", len(failure.Excerpt), maxExcerpt)
	}
	// A page in another script is cut between its characters (the attack on round 4's fixes, nit).
	_, failure, _ = refreshOnce(t, "claude", answerWith(502, strings.Repeat("é", 4*maxExcerpt), nil))
	if !utf8.ValidString(failure.Excerpt) || !strings.HasSuffix(failure.Excerpt, "…") {
		t.Fatalf("excerpt %q is cut inside a character", failure.Excerpt)
	}
}

// An answer is cut at a character's start, never inside one, with "…" where cut.
func TestAnAnswerIsCutBetweenCharacters(t *testing.T) {
	text := strings.Repeat("a", 199) + "é" + "tail"
	if cut := Cut(text, 200); cut != strings.Repeat("a", 199)+"…" {
		t.Fatalf("cut %q", cut)
	}
	if Cut("short", 200) != "short" {
		t.Fatal("a short answer was cut")
	}
}

// A request that never left (no connection) leaves the token unspent; one that went out and got
// no answer may have spent it, and is never sent again.
func TestARequestThatNeverLeftIsToldFromOneWhoseAnswerWasLost(t *testing.T) {
	Reset()
	t.Cleanup(Reset)

	// Nothing listens on a port just closed.
	listener, errListen := net.Listen("tcp", "127.0.0.1:0")
	if errListen != nil {
		t.Fatal(errListen)
	}
	closedURL := "http://" + listener.Addr().String() + "/token"
	_ = listener.Close()
	client := &http.Client{}
	send := func(url string) func(context.Context) (*http.Response, error) {
		return func(ctx context.Context) (*http.Response, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader("grant_type=refresh_token"))
			if err != nil {
				return nil, err
			}
			return client.Do(req)
		}
	}
	_, failure, calls := refreshOnce(t, "claude", send(closedURL))
	if failure == nil || failure.Kind != KindUnreachable || calls != 1 {
		t.Fatalf("a refused connection: failure %+v after %d requests, want unreachable after 1", failure, calls)
	}

	// A server that reads the request and drops the connection without an answer.
	var taken int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&taken, 1)
		_, _ = io.ReadAll(r.Body)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	t.Cleanup(server.Close)
	_, failure, calls = refreshOnce(t, "claude", send(server.URL+"/token"))
	if failure == nil || failure.Kind != KindLost {
		t.Fatalf("a dropped answer: failure %+v, want lost", failure)
	}
	if calls != 1 || atomic.LoadInt32(&taken) != 1 {
		t.Fatalf("a dropped answer was sent %d times (%d taken), want once", calls, taken)
	}
}

func TestATransportWithoutATraceIsJudgedByItsError(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	_, failure, _ := refreshOnce(t, "codex", func(context.Context) (*http.Response, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "auth.openai.com"}
	})
	if failure.Kind != KindUnreachable {
		t.Fatalf("a DNS error: kind %s, want unreachable", failure.Kind)
	}
	if answer := failure.Answer(); !strings.Contains(answer, "no such host") {
		t.Fatalf("answer %q, want why no answer came", answer)
	}
	_, failure, calls := refreshOnce(t, "codex", func(context.Context) (*http.Response, error) {
		return nil, errors.New("connection reset by peer")
	})
	if failure.Kind != KindLost || calls != 1 {
		t.Fatalf("a reset: kind %s after %d requests, want lost after 1", failure.Kind, calls)
	}
}

func TestAnUnreadableSuccessIsLostAndNeverReplayed(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	_, failure, calls := refreshOnce(t, "codex", answerWith(200, `{"access_token":`, nil))
	if failure == nil || failure.Kind != KindLost || calls != 1 {
		t.Fatalf("failure %+v after %d requests, want lost after 1", failure, calls)
	}
}

// A 429 holds every refresh of its provider until its Retry-After, and none of another's.
func TestA429HoldsTheProvidersNextRefreshes(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	_, failure, _ := refreshOnce(t, "claude", answerWith(429, `{}`, http.Header{"Retry-After": []string{"90"}}))
	if failure.Wait != 90*time.Second {
		t.Fatalf("wait = %s, want 90s", failure.Wait)
	}
	var calls int32
	_, err := Refresh(context.Background(), Exchange{Provider: "claude", Account: "other.json", RefreshToken: "another-token", Send: func(context.Context) (*http.Response, error) {
		atomic.AddInt32(&calls, 1)
		return answerWith(200, `{"access_token":"a"}`, nil)(context.Background())
	}})
	held, ok := AsFailure(err)
	if !ok || !held.Held || held.Kind != KindRateLimited || calls != 0 {
		t.Fatalf("another account's refresh: %v after %d requests, want held without a request", err, calls)
	}
	if held.Wait <= 85*time.Second || held.Wait > 90*time.Second {
		t.Fatalf("held wait = %s, want what is left of 90s", held.Wait)
	}
	if !HeldUntil("codex").IsZero() {
		t.Fatal("ChatGPT is held by Claude's 429")
	}
	answer, _, _ := refreshOnce(t, "codex", answerWith(200, `{"access_token":"a"}`, nil))
	if answer == nil {
		t.Fatal("ChatGPT's refresh did not go out beside Claude's hold")
	}
}

func TestRetryAfterIsReadAndBounded(t *testing.T) {
	at := func(header http.Header) time.Duration {
		hold, _ := retryAfter(&http.Response{Header: header})
		return hold
	}
	if got := at(http.Header{"Retry-After": []string{"1"}}); got != minHold {
		t.Fatalf("1s = %s, want the floor %s", got, minHold)
	}
	// Honoured up to an hour: before round 16 of Anvil's convenience audit (A2) it was cut to five
	// minutes, and the router asked again 25 minutes early.
	if got := at(http.Header{"Retry-After": []string{"1800"}}); got != 30*time.Minute {
		t.Fatalf("half an hour = %s, want 30m", got)
	}
	if got := at(http.Header{"Retry-After": []string{"7200"}}); got != time.Hour {
		t.Fatalf("two hours = %s, want the ceiling of an hour", got)
	}
	if got := at(http.Header{"Retry-After-Ms": []string{"30000"}}); got != 30*time.Second {
		t.Fatalf("30000 ms = %s, want 30s", got)
	}
	date := time.Now().Add(20 * time.Minute).UTC().Format(http.TimeFormat)
	if got := at(http.Header{"Retry-After": []string{date}}); got < 19*time.Minute || got > 20*time.Minute {
		t.Fatalf("a date twenty minutes ahead = %s", got)
	}
	// None said: rateLimitHold decides.
	if got := at(http.Header{}); got != 0 {
		t.Fatalf("none = %s, want 0", got)
	}
	// The review of round 16's A2: a number too large for a duration read as none, and a date
	// already past held the provider 5 s, past the doubling.
	for _, huge := range []string{"99999999999", "1e400"} {
		if got := at(http.Header{"Retry-After": []string{huge}}); got != time.Hour {
			t.Fatalf("Retry-After %s = %s, want the ceiling of an hour", huge, got)
		}
	}
	if got := at(http.Header{"Retry-After-Ms": []string{"99999999999999999999"}}); got != time.Hour {
		t.Fatalf("a huge Retry-After-Ms = %s, want the ceiling of an hour", got)
	}
	past := time.Now().Add(-10 * time.Minute).UTC().Format(http.TimeFormat)
	for _, unsaid := range []string{past, "-5", "soon"} {
		if got := at(http.Header{"Retry-After": []string{unsaid}}); got != 0 {
			t.Fatalf("Retry-After %q = %s, want none said (0), so the doubling applies", unsaid, got)
		}
	}
}

// clockAt makes the package's clock read what the returned pointer holds, for the test.
func clockAt(t *testing.T, at time.Time) *time.Time {
	t.Helper()
	clock := at
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = time.Now })
	return &clock
}

// limitedTo counts the requests a refresh sends and answers each as answer does.
func limitedTo(calls *atomic.Int32, answer func() *http.Response) func(context.Context) (*http.Response, error) {
	return func(context.Context) (*http.Response, error) {
		calls.Add(1)
		return answer(), nil
	}
}

func limitedAnswer(header http.Header) func() *http.Response {
	return func() *http.Response {
		return &http.Response{StatusCode: 429, Body: io.NopCloser(strings.NewReader(`{}`)), Header: header.Clone()}
	}
}

func okAnswer() *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"a"}`)), Header: http.Header{}}
}

// Round 16 of Anvil's convenience audit, A2: a token endpoint that says to wait half an hour holds
// every refresh of the provider for half an hour, not five minutes, and none of them reaches it
// before then.
func TestARetryAfterOfHalfAnHourHoldsTheProviderHalfAnHour(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	start := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	clock := clockAt(t, start)
	var calls atomic.Int32
	refresh := func(token string, answer func() *http.Response) error {
		_, err := Refresh(context.Background(), Exchange{Provider: "claude", Account: token, RefreshToken: token, Send: limitedTo(&calls, answer)})
		return err
	}
	err := refresh("rt-1", limitedAnswer(http.Header{"Retry-After": []string{"1800"}}))
	if failure, ok := AsFailure(err); !ok || failure.Kind != KindRateLimited || failure.Wait != 30*time.Minute || !failure.Said {
		t.Fatalf("the 429: %v, want rate limited for 30m, as it said", err)
	}
	if until := HeldUntil("claude"); !until.Equal(start.Add(30 * time.Minute)) {
		t.Fatalf("held until %s, want %s", until, start.Add(30*time.Minute))
	}
	for _, at := range []time.Duration{time.Minute, 5*time.Minute + time.Second, 29 * time.Minute} {
		*clock = start.Add(at)
		for _, token := range []string{"rt-1", "rt-2", "rt-3"} {
			err := refresh(token, okAnswer)
			// Held as the provider said: until the end it named (round 17 of Anvil's convenience
			// audit, A2's review).
			if failure, ok := AsFailure(err); !ok || !failure.Held || !failure.Said || !clock.Add(failure.Wait).Equal(start.Add(30*time.Minute)) {
				t.Fatalf("%s at +%s: %v, want held until the half hour it said", token, at, err)
			}
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("the endpoint was asked %d times in the half hour, want once", got)
	}
	*clock = start.Add(30*time.Minute + time.Second)
	if err := refresh("rt-2", okAnswer); err != nil {
		t.Fatalf("after the half hour: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("the endpoint was asked %d times, want twice", got)
	}
}

// Round 17 of Anvil's convenience audit, A2's review: a Retry-After past the hour the router holds
// a provider at most is cut to that hour, and the hour is the router's, never said as the
// provider's (a supervising app said "asked to wait until" an hour ahead of a 429 that asked for
// two). One of the hour exactly is the provider's own.
func TestARetryAfterPastTheHourIsCutAndNeverSaidAsTheProvidersTime(t *testing.T) {
	for _, c := range []struct {
		header http.Header
		said   bool
	}{
		{http.Header{"Retry-After": []string{"7200"}}, false},
		{http.Header{"Retry-After": []string{time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC).Format(http.TimeFormat)}}, false},
		{http.Header{"Retry-After-Ms": []string{"5400000"}}, false},
		{http.Header{"Retry-After": []string{"3600"}}, true},
	} {
		Reset()
		start := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
		clock := clockAt(t, start)
		var calls atomic.Int32
		refresh := func(token string, answer func() *http.Response) error {
			_, err := Refresh(context.Background(), Exchange{Provider: "claude", Account: token, RefreshToken: token, Send: limitedTo(&calls, answer)})
			return err
		}
		failure, ok := AsFailure(refresh("rt-cut", limitedAnswer(c.header)))
		if !ok || failure.Kind != KindRateLimited || failure.Wait != time.Hour || failure.Said != c.said {
			t.Fatalf("%v: %+v, want rate limited for the hour, said %v", c.header, failure, c.said)
		}
		// And so is the hold it leaves on the provider's other refreshes.
		*clock = start.Add(10 * time.Minute)
		held, ok := AsFailure(refresh("rt-other", okAnswer))
		if !ok || !held.Held || held.Said != c.said {
			t.Fatalf("%v: the held refresh %+v, want held, said %v", c.header, held, c.said)
		}
	}
	Reset()
}

// A 429 that says no Retry-After holds the provider a minute (5 s before round 16 of Anvil's
// convenience audit, A2), doubling with each further 429 up to an hour, and a refresh that works
// starts it again at a minute.
func TestA429WithoutRetryAfterHoldsAMinuteDoublingUntilARefreshWorks(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	start := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	clock := clockAt(t, start)
	var calls atomic.Int32
	refresh := func(answer func() *http.Response) error {
		_, err := Refresh(context.Background(), Exchange{Provider: "codex", Account: "a", RefreshToken: "rt", Send: limitedTo(&calls, answer)})
		return err
	}
	unsaid := limitedAnswer(http.Header{})
	for i, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, time.Hour, time.Hour} {
		err := refresh(unsaid)
		failure, ok := AsFailure(err)
		if !ok || failure.Held || failure.Kind != KindRateLimited || failure.Wait != want {
			t.Fatalf("429 %d: %v, want held for %s", i+1, err, want)
		}
		// The wait is the router's own: the provider named none (round 17 of Anvil's convenience
		// audit, A2's review).
		if failure.Said {
			t.Fatalf("429 %d: its wait is said to be the provider's, which named none", i+1)
		}
		if until := HeldUntil("codex"); !until.Equal(clock.Add(want)) {
			t.Fatalf("429 %d: held until %s, want %s", i+1, until, clock.Add(want))
		}
		// Within the hold nothing goes; once it ends, the next refresh asks again.
		*clock = clock.Add(want - time.Second)
		if failure, _ := AsFailure(refresh(okAnswer)); failure == nil || !failure.Held || failure.Said {
			t.Fatalf("429 %d: a refresh within the hold: %+v, want held by a wait the provider did not name", i+1, failure)
		}
		*clock = clock.Add(2 * time.Second)
	}
	if err := refresh(okAnswer); err != nil {
		t.Fatalf("after the last hold: %v", err)
	}
	if failure, _ := AsFailure(refresh(unsaid)); failure == nil || failure.Wait != time.Minute {
		t.Fatalf("a 429 after a refresh that worked: %+v, want held for a minute again", failure)
	}
}

// A hold never runs an access token out untried (round 16 of Anvil's convenience audit, A2): a
// refresh whose access token ends within LastTryLead goes through a 429's hold on the provider,
// one whose token has more time, or has ended already, waits for it.
func TestTheLastTryBeforeAnAccessTokenEndsGoesThroughTheHold(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	start := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	clockAt(t, start)
	var calls atomic.Int32
	refresh := func(token string, ends time.Time, answer func() *http.Response) error {
		ctx := context.Background()
		if !ends.IsZero() {
			ctx = WithAccessEnds(ctx, ends)
		}
		_, err := Refresh(ctx, Exchange{Provider: "claude", Account: token, RefreshToken: token, Send: limitedTo(&calls, answer)})
		return err
	}
	if err := refresh("rt-held", time.Time{}, limitedAnswer(http.Header{"Retry-After": []string{"3600"}})); err == nil {
		t.Fatal("the 429 did not fail")
	}
	for name, ends := range map[string]time.Time{
		"no end known":    {},
		"ending in 10m":   start.Add(10 * time.Minute),
		"ended a min ago": start.Add(-time.Minute),
	} {
		if failure, ok := AsFailure(refresh("rt-"+name, ends, okAnswer)); !ok || !failure.Held {
			t.Fatalf("%s: not held", name)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("%d requests went through the hold, want none", got-1)
	}
	if err := refresh("rt-last", start.Add(LastTryLead), okAnswer); err != nil {
		t.Fatalf("the last try before the access token ends: %v, want it sent through the hold", err)
	}
	// Refused again, it says so as a 429: never a sign-out.
	failure, ok := AsFailure(refresh("rt-last-again", start.Add(time.Minute), limitedAnswer(http.Header{"Retry-After": []string{"3600"}})))
	if !ok || failure.Held || failure.Kind != KindRateLimited || failure.Kind.Terminal() {
		t.Fatalf("a last try answered 429: %+v, want a 429 that ends nothing", failure)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("%d requests, want the two last tries beside the first", got)
	}
}

func TestTheAnswerSaysWhenTheSignInEnds(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	answer, _, _ := refreshOnce(t, "claude", answerWith(200, `{"access_token":"a","refresh_token":"b","expires_in":28800,"refresh_token_expires_in":2592000}`, nil))
	ends, ok := answer.SignInEndsAt()
	if !ok || ends.Sub(answer.ReceivedAt) < 30*24*time.Hour-time.Second || ends.Sub(answer.ReceivedAt) > 30*24*time.Hour {
		t.Fatalf("SignInEndsAt() = %s, %t, want 30 days after %s", ends, ok, answer.ReceivedAt)
	}
	if got := answer.ExpiresAt().Sub(answer.ReceivedAt); got != 8*time.Hour {
		t.Fatalf("access token lasts %s, want 8h", got)
	}
	answer, _, _ = refreshOnce(t, "codex", answerWith(200, `{"access_token":"a","expires_in":3600}`, nil))
	if _, ok := answer.SignInEndsAt(); ok {
		t.Fatal("an answer that gives no end has one")
	}
	if answer.RefreshToken != "rt-"+t.Name() {
		t.Fatalf("refresh token = %q, want the one spent, kept", answer.RefreshToken)
	}
}

func TestOneRefreshATokenAndTwoAProvider(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	var inFlight, most, calls int32
	release := make(chan struct{})
	send := func(context.Context) (*http.Response, error) {
		atomic.AddInt32(&calls, 1)
		n := atomic.AddInt32(&inFlight, 1)
		for {
			m := atomic.LoadInt32(&most)
			if n <= m || atomic.CompareAndSwapInt32(&most, m, n) {
				break
			}
		}
		<-release
		atomic.AddInt32(&inFlight, -1)
		return answerWith(200, `{"access_token":"a"}`, nil)(context.Background())
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		token := []string{"t1", "t1", "t2", "t3", "t4", "t5"}[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := Refresh(context.Background(), Exchange{Provider: "claude", Account: token, RefreshToken: token, Send: send}); err != nil {
				t.Errorf("refresh %s: %v", token, err)
			}
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&inFlight) < perProvider && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if got := atomic.LoadInt32(&inFlight); got != perProvider {
		t.Fatalf("%d refreshes out at once, want %d", got, perProvider)
	}
	close(release)
	wg.Wait()
	if most != perProvider {
		t.Fatalf("at most %d out at once, want %d", most, perProvider)
	}
	if calls != 5 {
		t.Fatalf("%d requests for 5 tokens, want one a token", calls)
	}
}

func TestARefreshOutlivesItsCaller(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var deadline time.Time
	_, err := Refresh(ctx, Exchange{Provider: "claude", Account: "a", RefreshToken: "t", Send: func(req context.Context) (*http.Response, error) {
		if req.Err() != nil {
			t.Fatalf("the request's context is done: %v", req.Err())
		}
		deadline, _ = req.Deadline()
		return answerWith(200, `{"access_token":"a"}`, nil)(req)
	}})
	if err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if deadline.IsZero() || deadline.Sub(time.Now()) > timeout {
		t.Fatalf("deadline = %s, want within %s", deadline, timeout)
	}
}

func TestARefreshNeverMakesASignInLastLonger(t *testing.T) {
	const early, late = "2026-12-01T10:00:00Z", "2026-12-20T10:00:00Z"
	cases := []struct{ kept, answered, want string }{
		{early, late, early},
		{late, early, early},
		{"", late, ""},     // a sign-in with no kept end learns none from a refresh (Claude Code)
		{early, "", early}, // an answer that gives none keeps the one kept
		{"", "", ""},       // never a guess
		{"not a time", "", ""},
	}
	for _, tc := range cases {
		if got := EndAfterRefresh(tc.kept, tc.answered); got != tc.want {
			t.Fatalf("EndAfterRefresh(%q, %q) = %q, want %q", tc.kept, tc.answered, got, tc.want)
		}
	}
}

// Claude's refresh answers give refresh_token_expires_in. Whether that is what is left of the
// sign-in or a fresh lifetime, two answers four hours apart tell: what is left gives one end
// twice, which is kept; a fresh lifetime moves the end with each answer, and none is kept.
func TestTwoAnswersThatAgreeGiveTheEndOfASignInThatKeptNone(t *testing.T) {
	first := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	fourHours := first.Add(4 * time.Hour)
	end := time.Date(2026, 12, 8, 23, 54, 0, 0, time.UTC)
	answer := func(received time.Time, expiresIn time.Duration) string {
		seconds := int64(expiresIn / time.Second)
		at, _ := SignInEnd(received, &seconds)
		return FormatEnd(at)
	}

	t.Run("remaining time", func(t *testing.T) {
		kept, held := EndAfterAnswers("", EndAnswered{}, answer(first, end.Sub(first)), first)
		if kept != "" || held.End != FormatEnd(end) || held.At != FormatEnd(first) {
			t.Fatalf("one answer: kept %q, held %+v; want none kept and the answer held", kept, held)
		}
		// Four hours on, the same end, to the second but for the rounding of each answer.
		kept, held = EndAfterAnswers("", held, answer(fourHours, end.Sub(fourHours)+2*time.Second), fourHours)
		if kept != FormatEnd(end) || held != (EndAnswered{}) {
			t.Fatalf("two answers that agree: kept %q, held %+v; want %s kept, nothing held", kept, held, FormatEnd(end))
		}
		// Kept, it only ever moves earlier.
		if got := EndAfterRefresh(kept, FormatEnd(end.Add(48*time.Hour))); got != FormatEnd(end) {
			t.Fatalf("a later answer moved the learned end to %s", got)
		}
	})

	t.Run("fresh lifetime", func(t *testing.T) {
		const lifetime = 30 * 24 * time.Hour
		kept, held := EndAfterAnswers("", EndAnswered{}, answer(first, lifetime), first)
		kept, held = EndAfterAnswers(kept, held, answer(fourHours, lifetime), fourHours)
		if kept != "" {
			t.Fatalf("a fresh lifetime at each answer gave an end: %s", kept)
		}
		if held.End != FormatEnd(fourHours.Add(lifetime)) || held.At != FormatEnd(fourHours) {
			t.Fatalf("the later answer is not the one held: %+v", held)
		}
		later := fourHours.Add(4 * time.Hour)
		if kept, _ = EndAfterAnswers(kept, held, answer(later, lifetime), later); kept != "" {
			t.Fatalf("a third fresh lifetime gave an end: %s", kept)
		}
	})

	t.Run("answers too close to tell", func(t *testing.T) {
		_, held := EndAfterAnswers("", EndAnswered{}, answer(first, end.Sub(first)), first)
		soon := first.Add(10 * time.Minute)
		kept, after := EndAfterAnswers("", held, answer(soon, end.Sub(soon)), soon)
		if kept != "" || after != held {
			t.Fatalf("an answer ten minutes on: kept %q, held %+v; want the first still held", kept, after)
		}
	})

	t.Run("an answer without an end", func(t *testing.T) {
		_, held := EndAfterAnswers("", EndAnswered{}, answer(first, end.Sub(first)), first)
		if kept, after := EndAfterAnswers("", held, "", fourHours); kept != "" || after != held {
			t.Fatalf("an answer without an end: kept %q, held %+v", kept, after)
		}
	})

	t.Run("a kept end", func(t *testing.T) {
		kept, held := EndAfterAnswers(FormatEnd(end), EndAnswered{End: FormatEnd(end), At: FormatEnd(first)}, FormatEnd(end.Add(-time.Hour)), fourHours)
		if kept != FormatEnd(end.Add(-time.Hour)) || held != (EndAnswered{}) {
			t.Fatalf("with an end kept: kept %q, held %+v", kept, held)
		}
	})
}

// A caller whose deadline ends while it waits for a slot gives up alone: the caller sharing its
// refresh (the refresh loop beside a request) leads it once a slot frees, and gets its answer.
func TestACallerGivingUpBeforeSendingFailsNoOtherCaller(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	release := make(chan struct{})
	busy := func(context.Context) (*http.Response, error) {
		<-release
		return answerWith(200, `{"access_token":"a"}`, nil)(context.Background())
	}
	for _, token := range []string{"busy-1", "busy-2"} {
		go func() {
			_, _ = Refresh(context.Background(), Exchange{Provider: "claude", Account: token, RefreshToken: token, Send: busy})
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(slotsOf("claude")) < perProvider && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	var sends int32
	send := func(context.Context) (*http.Response, error) {
		atomic.AddInt32(&sends, 1)
		return answerWith(200, `{"access_token":"fresh"}`, nil)(context.Background())
	}
	x := Exchange{Provider: "claude", Account: "a.json", RefreshToken: "shared", Send: send}
	hurried, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	first := make(chan error, 1)
	go func() {
		_, err := Refresh(hurried, x)
		first <- err
	}()
	time.Sleep(10 * time.Millisecond)
	second := make(chan *Answer, 1)
	go func() {
		answer, err := Refresh(context.Background(), x)
		if err != nil {
			t.Errorf("the patient caller: %v", err)
		}
		second <- answer
	}()
	if err := <-first; !errors.Is(err, ErrNotSent) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the hurried caller: %v, want not sent for its deadline", err)
	}
	close(release)
	if answer := <-second; answer == nil || answer.AccessToken != "fresh" {
		t.Fatalf("the patient caller got %+v", answer)
	}
	if got := atomic.LoadInt32(&sends); got != 1 {
		t.Fatalf("the shared token was sent %d times, want once", got)
	}
}
