package claude

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// devyre: a long-lived token, what `claude setup-token` makes, asked for as Claude Code 2.1.296
// asks for it: no request reaches a real host (each is answered here).

// devyreCounts answers the count the check and a revocation's proof ask (TokenCount, which the
// executor gives in the router, as a session's own count: runtime/executor
// devyre_token_count_test.go) as answer says, for this test, and keeps the tokens it was asked with.
func devyreCounts(t *testing.T, answer func(token string) (int, string)) *[]string {
	t.Helper()
	asked := []string{}
	previous := tokenCount
	RegisterTokenCount(func(_ context.Context, _ *config.Config, _, _ string, token string) (int, string) {
		asked = append(asked, token)
		return answer(token)
	})
	t.Cleanup(func() { RegisterTokenCount(previous) })
	return &asked
}

func TestDevyreALongLivedAuthorizeURLAsksForInferenceAlone(t *testing.T) {
	auth := &ClaudeAuth{}
	raw, state, err := auth.GenerateLongLivedAuthURL("state-value", &PKCECodes{CodeChallenge: "challenge"}, "")
	if err != nil || state != "state-value" {
		t.Fatalf("GenerateLongLivedAuthURL: %v %q", err, state)
	}
	parsed, _ := url.Parse(raw)
	query := parsed.Query()
	if query.Get("scope") != "user:inference" || query.Get("redirect_uri") != RedirectURI ||
		query.Get("client_id") != ClientID || query.Get("code") != "true" || query.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorize URL %s, want a login's with the inference scope alone", raw)
	}
	raw, _, _ = auth.GenerateLongLivedAuthURL("s", &PKCECodes{CodeChallenge: "c"}, ManualRedirectURI)
	if parsed, _ = url.Parse(raw); parsed.Query().Get("redirect_uri") != ManualRedirectURI {
		t.Fatalf("authorize URL %s, want the redirect asked for", raw)
	}
}

// The exchange asks for a year (`expires_in` last, as Claude Code appends it), keeps no refresh
// token to refresh with, ends the sign-in when the token ends, keeps the answer's identity and
// scope, and replays setup-token's lookup alone: the profile, which may refuse such a token.
func TestDevyreALongLivedExchangeAsksForAYearAndKeepsNothingToRefresh(t *testing.T) {
	var order []string
	var body []byte
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		order = append(order, req.URL.String())
		switch req.URL.String() {
		case TokenURL:
			body, _ = io.ReadAll(req.Body)
			return jsonResponse(req, `{"access_token":"devyre-test-long-lived","refresh_token":"devyre-test-grant","expires_in":31536000,
				"scope":"user:inference","token_type":"Bearer",
				"account":{"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","email_address":"user@example.com"},
				"organization":{"uuid":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","name":"Example Org"}}`), nil
		case ProfileURL:
			return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{"error":"scope"}`)), Header: make(http.Header), Request: req}, nil
		default:
			t.Fatalf("unexpected request %s", req.URL)
			return nil, nil
		}
	})}}
	before := time.Now()
	bundle, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "auth-code", "state-value", &PKCECodes{CodeVerifier: "verifier"}, "")
	if err != nil {
		t.Fatal(err)
	}
	wantBody := `{"grant_type":"authorization_code","code":"auth-code","redirect_uri":"` + RedirectURI + `","client_id":"` + ClientID +
		`","code_verifier":"verifier","state":"state-value","expires_in":31536000}`
	if string(body) != wantBody {
		t.Fatalf("exchange body %s, want %s", body, wantBody)
	}
	if len(order) != 2 || order[1] != ProfileURL {
		t.Fatalf("requests %v, want the exchange and the profile alone", order)
	}
	data := bundle.TokenData
	if data.RefreshToken != "" || data.RevocationToken != "devyre-test-grant" || !data.LongLived || data.Scope != "user:inference" {
		t.Fatalf("token data %+v, want no refresh token, the grant kept to revoke, long-lived, its scope", data)
	}
	ends, ok := tokenrefresh.ParseEnd(data.RefreshTokenExpiresAt)
	expires, errExpire := time.Parse(time.RFC3339, data.Expire)
	year := 365 * 24 * time.Hour
	if !ok || errExpire != nil || ends.Before(before.Add(year-time.Second)) || ends.After(time.Now().Add(year)) || !expires.Equal(ends) {
		t.Fatalf("ends %q, access ends %q, want both a year from now", data.RefreshTokenExpiresAt, data.Expire)
	}
	if data.AccountUUID != "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" || data.OrganizationUUID != "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" || data.Email != "user@example.com" {
		t.Fatalf("identity %+v, want the answer's", data)
	}
	storage := auth.CreateTokenStorage(bundle)
	saved, _ := json.Marshal(storage)
	for _, want := range []string{`"setup_token":true`, `"scope":"user:inference"`, `"revocation_token":"devyre-test-grant"`, `"refresh_token":""`} {
		if !strings.Contains(string(saved), want) {
			t.Fatalf("token file %s lacks %s", saved, want)
		}
	}
	// A four-week sign-in's file says none of it.
	plain, _ := json.Marshal(auth.CreateTokenStorage(&ClaudeAuthBundle{TokenData: ClaudeTokenData{AccessToken: "a", RefreshToken: "r"}}))
	for _, absent := range []string{"setup_token", "revocation_token", `"scope"`} {
		if strings.Contains(string(plain), absent) {
			t.Fatalf("a four-week token file %s says %s", plain, absent)
		}
	}
}

// An answer that gives no life is taken for the year asked for, as Claude Code shows it.
func TestDevyreALongLivedAnswerWithoutALifeIsTheYearAsked(t *testing.T) {
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() == TokenURL {
			return jsonResponse(req, `{"access_token":"devyre-test-long-lived"}`), nil
		}
		return jsonResponse(req, `{"account":{"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","email":"user@example.com"}}`), nil
	})}}
	bundle, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, ManualRedirectURI)
	if err != nil {
		t.Fatal(err)
	}
	ends, ok := tokenrefresh.ParseEnd(bundle.TokenData.RefreshTokenExpiresAt)
	if !ok || ends.Before(time.Now().Add(364*24*time.Hour)) || bundle.TokenData.Scope != LongLivedScope || bundle.TokenData.RevocationToken != "" {
		t.Fatalf("token data %+v, want a year, the scope asked for, nothing to revoke but the token", bundle.TokenData)
	}
	if bundle.TokenData.Email != "user@example.com" {
		t.Fatalf("email %q, want the profile's where it answered", bundle.TokenData.Email)
	}
}

// Ending a long-lived token asks Claude's revocation endpoint for its grant and the token, in the
// shape Claude Code's sign-out sends. A 200 proves nothing (the attack's finding 5): the token is
// ended only when a count of a message's tokens took it just before and refuses it afterwards
// (the second round's minor 5: a count, which this scope must be taken for, never the models list,
// which Claude Code never asks with OAuth).
func TestDevyreALongLivedTokenIsRevokedAsClaudeCodeRevokesAndProvedEnded(t *testing.T) {
	type sent struct{ hint, token, body string }
	var asked []sent
	answer := map[string]int{"refresh_token": http.StatusOK, "access_token": http.StatusBadRequest}
	// The count's answer to the token before any revocation of it, and after one.
	before, after := http.StatusOK, http.StatusUnauthorized
	counted := devyreCounts(t, func(string) (int, string) {
		if len(asked) > 0 {
			return after, ""
		}
		return before, ""
	})
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.URL.String() == RevokeURL && req.Method == http.MethodPost && req.Header.Get("Content-Type") == "application/json":
			raw, _ := io.ReadAll(req.Body)
			var request revokeRequest
			_ = json.Unmarshal(raw, &request)
			asked = append(asked, sent{request.TokenTypeHint, request.Token, string(raw)})
			return &http.Response{StatusCode: answer[request.TokenTypeHint], Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: req}, nil
		}
		t.Fatalf("unexpected %s %s", req.Method, req.URL)
		return nil, nil
	})}}
	revoke := func(grant string) RevokeOutcome {
		asked, *counted = nil, nil
		return auth.RevokeLongLivedToken(context.Background(), "idx", "devyre-test-long-lived", grant)
	}
	if revoke("devyre-test-grant") != RevokeEnded {
		t.Fatal("a token taken before its grant's revocation and refused after it reads as not ended")
	}
	want := `{"token":"devyre-test-grant","token_type_hint":"refresh_token","client_id":"` + ClientID + `"}`
	if len(asked) != 2 || asked[0].body != want || asked[1].hint != "access_token" || asked[1].token != "devyre-test-long-lived" {
		t.Fatalf("revocations %+v, want the grant's (%s) then the token's", asked, want)
	}
	if proofs := *counted; len(proofs) != 2 || proofs[0] != "devyre-test-long-lived" || proofs[1] != proofs[0] {
		t.Fatalf("proofs %v, want a count asked with the token before and after", proofs)
	}
	// A 200 and a token that still works: left.
	after = http.StatusOK
	if revoke("devyre-test-grant") != RevokeLeft {
		t.Fatal("a token that still works after its revocation reads as anything but left")
	}
	// A count refused while the token still works proves nothing: left.
	before, after = http.StatusForbidden, http.StatusForbidden
	if revoke("devyre-test-grant") != RevokeLeft {
		t.Fatal("a token the count never took reads as anything but left")
	}
	// No 200 at all: left, and nothing asked with the token after.
	before, after = http.StatusOK, http.StatusUnauthorized
	if revoke("") != RevokeLeft {
		t.Fatal("a refused revocation reads as anything but left")
	}
	if len(asked) != 1 || asked[0].hint != "access_token" || len(*counted) != 1 {
		t.Fatalf("revocations %+v, proofs %v; want the token's revocation alone, asked with it before", asked, *counted)
	}
	// The carry's second attack: no answer, or one that passes, is no answer to go by. Asked again
	// later, never left for it.
	offline := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("no network")
	})}}
	before, after = 0, 0
	if got := offline.RevokeLongLivedToken(context.Background(), "idx", "devyre-test-long-lived", "devyre-test-grant"); got != RevokeUnanswered {
		t.Fatalf("no answer reads as %v, want unanswered", got)
	}
	for _, passes := range []int{http.StatusTooManyRequests, http.StatusRequestTimeout, http.StatusBadGateway} {
		// The revocations pass: unanswered.
		answer["refresh_token"], answer["access_token"] = passes, passes
		before, after = http.StatusOK, http.StatusUnauthorized
		if got := revoke("devyre-test-grant"); got != RevokeUnanswered {
			t.Fatalf("revocations answered %d read as %v, want unanswered", passes, got)
		}
		// Revoked, and the count before or after passes: nothing proved, asked again.
		answer["refresh_token"], answer["access_token"] = http.StatusOK, http.StatusOK
		before, after = passes, http.StatusUnauthorized
		if got := revoke("devyre-test-grant"); got != RevokeUnanswered {
			t.Fatalf("a count before answered %d reads as %v, want unanswered", passes, got)
		}
		before, after = http.StatusOK, passes
		if got := revoke("devyre-test-grant"); got != RevokeUnanswered {
			t.Fatalf("a count after answered %d reads as %v, want unanswered", passes, got)
		}
	}
}

// The attack's finding 3 (its probe): an answer that ignored the life asked for, with a refresh
// token, is a sign-in that renews, with the scope it was granted.
func TestDevyreAShortLifeAnswerWithARefreshTokenRenews(t *testing.T) {
	var refreshBody []byte
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case TokenURL:
			body, _ := io.ReadAll(req.Body)
			if strings.Contains(string(body), `"grant_type":"refresh_token"`) {
				refreshBody = body
				return jsonResponse(req, `{"access_token":"devyre-test-short-2","refresh_token":"devyre-test-refresh-2","expires_in":28800}`), nil
			}
			return jsonResponse(req, `{"access_token":"devyre-test-short","refresh_token":"devyre-test-refresh","expires_in":28800,
				"scope":"user:inference","token_type":"Bearer",
				"account":{"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","email_address":"user@example.com"},
				"organization":{"uuid":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","name":"Example Org"}}`), nil
		default:
			return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: req}, nil
		}
	})}}
	bundle, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, "")
	if err != nil {
		t.Fatal(err)
	}
	d := bundle.TokenData
	expires, _ := time.Parse(time.RFC3339, d.Expire)
	if d.LongLived || d.RefreshToken != "devyre-test-refresh" || d.RevocationToken != "" || d.Scope != "user:inference" || time.Until(expires) > 9*time.Hour {
		t.Fatalf("short life: %+v, want a renewing sign-in that keeps its refresh token and scope", d)
	}
	saved, _ := json.Marshal(auth.CreateTokenStorage(bundle))
	if strings.Contains(string(saved), "setup_token") || !strings.Contains(string(saved), `"refresh_token":"devyre-test-refresh"`) {
		t.Fatalf("token file %s, want no long-lived mark and the refresh token", saved)
	}
	tokenrefresh.Reset()
	if _, err := auth.RefreshTokensWithScope(context.Background(), "idx", d.RefreshToken, d.Scope); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(refreshBody), `"scope":"user:inference"`) {
		t.Fatalf("refresh body %s, want the scope it was granted", refreshBody)
	}
}

// The attack's finding 4 (its probe): an answer that names no account, the profile refused, saves
// nothing: the sign-in fails, and the token it gave is revoked.
func TestDevyreALongLivedSignInThatNamesNoAccountSavesNothing(t *testing.T) {
	var revoked []string
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case TokenURL:
			return jsonResponse(req, `{"access_token":"devyre-test-long","expires_in":31536000,"scope":"user:inference","token_type":"Bearer"}`), nil
		case RevokeURL:
			raw, _ := io.ReadAll(req.Body)
			revoked = append(revoked, string(raw))
			return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: req}, nil
		default:
			return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: req}, nil
		}
	})}}
	bundle, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, "")
	if !errors.Is(err, ErrNoIdentity) || bundle != nil {
		t.Fatalf("exchange: %v, %v; want ErrNoIdentity and nothing", bundle, err)
	}
	if len(revoked) != 1 || !strings.Contains(revoked[0], "devyre-test-long") {
		t.Fatalf("revoked %v, want the token it gave", revoked)
	}
}

// The attack's nit: a plan the one profile lookup answers is kept, in the profile's own shape.
func TestDevyreAPlanTheProfileAnswersIsKept(t *testing.T) {
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() == TokenURL {
			return jsonResponse(req, `{"access_token":"devyre-test-long","expires_in":31536000,"scope":"user:inference",
				"account":{"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","email_address":"user@example.com"}}`), nil
		}
		return jsonResponse(req, `{"account":{"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","email":"user@example.com","has_claude_max":true,"display_name":"Someone"},
			"organization":{"uuid":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","organization_type":"claude_max","rate_limit_tier":"default_claude_max_20x","subscription_status":"active","billing_type":"stripe"}}`), nil
	})}}
	bundle, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, "")
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := json.Marshal(bundle.TokenData.ProfilePlan)
	want := `{"account":{"has_claude_max":true},"organization":{"organization_type":"claude_max","rate_limit_tier":"default_claude_max_20x","subscription_status":"active"}}`
	if string(plan) != want {
		t.Fatalf("plan kept %s, want %s", plan, want)
	}
}

// devyreRefusedExchanges answers the long-lived exchange (the one with `expires_in`) with
// refusal, and the four-week one with fourWeeks (a refusal too where it starts with a status),
// recording each exchange's body.
func devyreRefusedExchanges(t *testing.T, refusal string, fourWeeks string, bodies *[]string) *ClaudeAuth {
	t.Helper()
	answer := func(req *http.Request, text string) *http.Response {
		if status, body, refused := strings.Cut(text, " "); refused && len(status) == 3 && status[0] >= '4' && status[0] <= '5' {
			code, _ := strconv.Atoi(status)
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: req}
		}
		return jsonResponse(req, text)
	}
	return &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case TokenURL:
			raw, _ := io.ReadAll(req.Body)
			*bodies = append(*bodies, string(raw))
			if strings.Contains(string(raw), `"expires_in"`) {
				return answer(req, refusal), nil
			}
			return answer(req, fourWeeks), nil
		case ProfileURL:
			return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: req}, nil
		default:
			t.Fatalf("unexpected request %s", req.URL)
			return nil, nil
		}
	})}}
}

const devyreFourWeekAnswer = `{"access_token":"devyre-test-four-weeks","refresh_token":"devyre-test-refresh","expires_in":28800,
	"refresh_token_expires_in":2419200,"scope":"user:inference","token_type":"Bearer",
	"account":{"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","email_address":"user@example.com"},
	"organization":{"uuid":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","name":"Example Org"}}`

// Round 5 of the audit, finding 2 (the brief's first item): a long-lived exchange Claude refuses,
// whatever it answers but a token, goes on as a four-week sign-in with the same code (the login's
// body, without the year), renewed with the scope it was granted, its refusal kept as why with
// Claude's words, so its row and the listing say it.
func TestDevyreARefusedLongLivedExchangeGoesOnForFourWeeks(t *testing.T) {
	for name, refusal := range map[string]string{
		"a 400 with an OAuth error": `400 {"error":"invalid_request","error_description":"expires_in is not allowed"}`,
		"a 403 page":                `403 <html><body>Forbidden</body></html>`,
		"a 400 in Anthropic's shape about the life asked": `400 {"type":"error","error":{"type":"invalid_request_error","message":"expires_in is not supported for this client"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var bodies []string
			auth := devyreRefusedExchanges(t, refusal, devyreFourWeekAnswer, &bodies)
			bundle, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "auth-code", "state-value", &PKCECodes{CodeVerifier: "verifier"}, "")
			if err != nil {
				t.Fatalf("exchange: %v, want a four-week sign-in", err)
			}
			wantFourWeeks := `{"grant_type":"authorization_code","code":"auth-code","redirect_uri":"` + RedirectURI + `","client_id":"` + ClientID +
				`","code_verifier":"verifier","state":"state-value"}`
			if len(bodies) != 2 || !strings.HasSuffix(bodies[0], `"expires_in":31536000}`) || bodies[1] != wantFourWeeks {
				t.Fatalf("exchanges %q, want the long-lived one, then the same code without the year", bodies)
			}
			d := bundle.TokenData
			if d.LongLived || d.RefreshToken != "devyre-test-refresh" || d.Scope != "user:inference" || d.RefreshTokenExpiresAt == "" {
				t.Fatalf("token data %+v, want a four-week sign-in that renews with its scope and its end", d)
			}
			refused := d.LongLivedRefused
			if refused == nil || refused.At == "" || refused.Answer == "" {
				t.Fatalf("refusal kept %+v, want when and Claude's words", refused)
			}
			if strings.Contains(refused.Answer, "devyre-test") {
				t.Fatalf("refusal kept %+v names a token", refused)
			}
			saved, _ := json.Marshal(auth.CreateTokenStorage(bundle))
			if !strings.Contains(string(saved), `"long_lived_refused":{"at":"`) || strings.Contains(string(saved), "setup_token") {
				t.Fatalf("token file %s, want the refusal kept and no long-lived mark", saved)
			}
		})
	}
	var bodies []string
	auth := devyreRefusedExchanges(t, `400 {"error":"invalid_request","error_description":"expires_in is not allowed"}`, devyreFourWeekAnswer, &bodies)
	bundle, _ := auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, "")
	if refused := bundle.TokenData.LongLivedRefused; refused.Status != http.StatusBadRequest || refused.Answer != "invalid_request: expires_in is not allowed" {
		t.Fatalf("refusal kept %+v, want its status and Claude's words", refused)
	}
}

// Anvil's round 15 of the convenience audit, A/B's F1: a sign-in of a sequence in which Claude
// refused the long life with its code spent asks for four weeks at once (the management handler's
// `long_life_refused`): its one exchange is a login's, without the year, so it never meets that
// refusal, and its token is a four-week sign-in that renews.
func TestDevyreAFourWeekSignInAfterASpentRefusalAsksNoYear(t *testing.T) {
	var bodies []string
	refusing := devyreRefusedExchanges(t, `400 {"error":"invalid_request","error_description":"expires_in is not allowed"}`, devyreFourWeekAnswer, &bodies)
	// A login's exchange looks the account's roles up after it, as Claude Code does: advisory.
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() == RolesURL {
			return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: req}, nil
		}
		return refusing.httpClient.Transport.RoundTrip(req)
	})}}
	bundle, err := auth.ExchangeCodeForTokens(context.Background(), "auth-code", "state-value", &PKCECodes{CodeVerifier: "verifier"})
	if err != nil {
		t.Fatalf("exchange: %v, want a four-week sign-in", err)
	}
	if len(bodies) != 1 || strings.Contains(bodies[0], "expires_in") {
		t.Fatalf("exchanges %q, want one, without the year", bodies)
	}
	if d := bundle.TokenData; d.LongLived || d.RefreshToken != "devyre-test-refresh" || d.LongLivedRefused != nil {
		t.Fatalf("token data %+v, want a four-week sign-in that renews", d)
	}
}

// A short life asked a year is a four-week sign-in too, said as one, with its life as why.
func TestDevyreAShortLifeAnswerIsSaidAsAFourWeekSignIn(t *testing.T) {
	var bodies []string
	auth := devyreRefusedExchanges(t, devyreFourWeekAnswer, devyreFourWeekAnswer, &bodies)
	bundle, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, "")
	if err != nil {
		t.Fatal(err)
	}
	refused := bundle.TokenData.LongLivedRefused
	if len(bodies) != 1 || refused == nil || refused.Status != http.StatusOK || refused.Answer != "a token of 8 hours with a refresh token" {
		t.Fatalf("exchanges %d, refusal %+v; want one exchange and the life as why", len(bodies), refused)
	}
	// A long-lived answer is none.
	bodies = nil
	auth = devyreRefusedExchanges(t, `{"access_token":"devyre-test-long","expires_in":31536000,"scope":"user:inference",
		"account":{"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","email_address":"user@example.com"}}`, devyreFourWeekAnswer, &bodies)
	if bundle, err = auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, ""); err != nil || bundle.TokenData.LongLivedRefused != nil || !bundle.TokenData.LongLived {
		t.Fatalf("long-lived answer: %+v %v, want a long-lived token and no refusal", bundle, err)
	}
}

// A refused exchange whose code the four-week one cannot take (the refused exchange spent it)
// saves nothing, and comes back with the refusal, for the router to keep for the account.
func TestDevyreARefusalWhoseCodeIsSpentComesBackToBeKept(t *testing.T) {
	var bodies []string
	auth := devyreRefusedExchanges(t, `400 {"error":"invalid_request","error_description":"expires_in is not allowed"}`,
		`400 {"error":"invalid_grant","error_description":"Invalid 'code' in request."}`, &bodies)
	bundle, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, "")
	var refused *LongLivedRefusedError
	if !errors.Is(err, ErrLongLivedRefused) || !errors.As(err, &refused) || bundle != nil || len(bodies) != 2 {
		t.Fatalf("exchange: %+v %v after %d exchanges, want ErrLongLivedRefused after two", bundle, err, len(bodies))
	}
	if refused.Refusal.Status != http.StatusBadRequest || refused.Refusal.Answer != "invalid_request: expires_in is not allowed" || refused.Refusal.At == "" {
		t.Fatalf("refusal %+v, want the long-lived refusal with its time", refused.Refusal)
	}
	// The four-week exchange refused alike: no refusal of the long life, nothing to keep.
	bodies = nil
	auth = devyreRefusedExchanges(t, `403 {"error":"unauthorized_client"}`, `403 {"error":"unauthorized_client"}`, &bodies)
	if _, err = auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, ""); err == nil || errors.Is(err, ErrLongLivedRefused) || len(bodies) != 2 {
		t.Fatalf("refused alike: %v after %d exchanges, want a refused exchange's error", err, len(bodies))
	}
}

// The attack on round 5's fallback (its probe, probes/zz_attack_s7_fallback_test.go): answers that
// are no refusal of a long-lived token. A 429 or a 5xx passes: one exchange, failed as
// ErrExchangeTemporary, nothing kept. A refused code, in every shape Claude gives one: one
// exchange, failed as a refused code's. A 200 without a token: one exchange, never posted again,
// failed as ErrNoTokenInAnswer; one whose token is under another key is read, and kept.
func TestDevyreAnswersThatAreNoRefusalOfALongLivedToken(t *testing.T) {
	cases := []struct {
		name   string
		answer string
		want   error
	}{
		{"429 at the token endpoint", `429 {"error":{"type":"rate_limit_error","message":"Rate limited"}}`, ErrExchangeTemporary},
		{"503 overloaded", `503 {"error":{"type":"overloaded_error","message":"Overloaded"}}`, ErrExchangeTemporary},
		{"500", `500 {"error":{"type":"api_error","message":"Internal server error"}}`, ErrExchangeTemporary},
		// The attack on round 7's sign-ins, a nit: a request timeout read as Claude refusing the life.
		{"408 request timeout", `408 {"error":{"type":"timeout_error","message":"Request timeout"}}`, ErrExchangeTemporary},
		{"a bad code in Anthropic's own error shape", `400 {"type":"error","error":{"type":"invalid_request_error","message":"Invalid authorization code"}}`, nil},
		{"invalid_grant with a top-level code", `400 {"error":"invalid_grant","code":"code_expired","error_description":"The code has expired"}`, nil},
		{"invalid_grant as a nested type", `400 {"type":"error","error":{"type":"invalid_grant","message":"Invalid code"}}`, nil},
		{"invalid_grant on a 401", `401 {"error":"invalid_grant","error_description":"Invalid 'code' in request."}`, nil},
		{"a 200 proxy page", `<html>Sign in to the network</html>`, ErrNoTokenInAnswer},
		{"a 200 without a token", `{"token_type":"Bearer"}`, ErrNoTokenInAnswer},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var bodies []string
			auth := devyreRefusedExchanges(t, c.answer, devyreFourWeekAnswer, &bodies)
			bundle, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, "")
			if err == nil || bundle != nil || len(bodies) != 1 {
				t.Fatalf("%+v %v after %d exchanges, want a failure after one", bundle, err, len(bodies))
			}
			if errors.Is(err, ErrLongLivedRefused) {
				t.Fatalf("%v: read as a refused long-lived token", err)
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
			if c.want == nil && (errors.Is(err, ErrExchangeTemporary) || errors.Is(err, ErrNoTokenInAnswer)) {
				t.Fatalf("%v, want a refused code's", err)
			}
		})
	}
	var bodies []string
	auth := devyreRefusedExchanges(t, `{"token":{"access_token":"devyre-test-minted","scope":"user:inference",
		"account":{"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","email_address":"user@example.com"}},"expires_in":31536000}`,
		`400 {"error":"invalid_grant","error_description":"Invalid 'code' in request."}`, &bodies)
	bundle, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, "")
	if err != nil || len(bodies) != 1 || bundle.TokenData.AccessToken != "devyre-test-minted" || !bundle.TokenData.LongLived {
		t.Fatalf("a token under another key: %+v %v after %d exchanges, want it read, long-lived, after one", bundle, err, len(bodies))
	}
}

// A code Claude refuses itself (invalid_grant: a wrong paste, a code used or expired) is no
// refusal of a long-lived token: no four-week exchange is sent, and the sign-in fails as a refused
// code's.
func TestDevyreARefusedCodeIsNoRefusalOfALongLivedToken(t *testing.T) {
	for _, status := range []string{"400", "403"} {
		var bodies []string
		auth := devyreRefusedExchanges(t, status+` {"error":"invalid_grant","error_description":"Invalid 'code' in request."}`, devyreFourWeekAnswer, &bodies)
		bundle, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, "")
		if status == "403" {
			// A 403 is no refused code: the four-week exchange goes on.
			if err != nil || bundle.TokenData.LongLivedRefused == nil || len(bodies) != 2 {
				t.Fatalf("403: %+v %v after %d exchanges, want a four-week sign-in", bundle, err, len(bodies))
			}
			continue
		}
		if err == nil || errors.Is(err, ErrLongLivedRefused) || len(bodies) != 1 {
			t.Fatalf("refused code: %v after %d exchanges, want a refused code's error after one", err, len(bodies))
		}
	}
}

// A long-lived token carried to several computers is revoked by each that removes it (devyre:
// management devyre_carry.go): one asked with it before its revocation that the API already refuses
// in the words of an ended token was ended (another computer revoked it first, or claude.ai did),
// which proves it as the count after a revocation does; a refusal in other words proves nothing.
func TestDevyreATokenAlreadyRevokedReadsAsEnded(t *testing.T) {
	words := `{"type":"error","error":{"type":"authentication_error","message":"OAuth token has been revoked. Please obtain a new token."}}`
	revocations := 0
	devyreCounts(t, func(string) (int, string) { return http.StatusUnauthorized, words })
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case RevokeURL:
			revocations++
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: req}, nil
		}
		t.Fatalf("unexpected %s %s", req.Method, req.URL)
		return nil, nil
	})}}
	if auth.RevokeLongLivedToken(context.Background(), "idx", "devyre-test-carried", "devyre-test-grant") != RevokeEnded {
		t.Fatal("a token the API says was revoked reads as anything but ended")
	}
	if revocations != 2 {
		t.Fatalf("%d revocations, want the grant's and the token's all the same", revocations)
	}
	words = `{"type":"error","error":{"type":"authentication_error","message":"OAuth access token is invalid"}}`
	if auth.RevokeLongLivedToken(context.Background(), "idx", "devyre-test-carried", "") != RevokeLeft {
		t.Fatal("a refusal in other words reads as anything but left")
	}
}

// Every Claude sign-in keeps when it was made, to the millisecond in UTC: a long-lived token's
// name among the computers it is carried to (devyre: management devyre_carry.go).
func TestDevyreASignInKeepsWhenItWasMade(t *testing.T) {
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() == TokenURL {
			return jsonResponse(req, `{"access_token":"devyre-test-long-lived","expires_in":31536000,"scope":"user:inference",
				"account":{"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","email_address":"user@example.com"}}`), nil
		}
		return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: req}, nil
	})}}
	before := time.Now().Add(-time.Second)
	bundle, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, "")
	if err != nil {
		t.Fatal(err)
	}
	made, errParse := time.Parse(time.RFC3339Nano, bundle.TokenData.SignedInAt)
	if errParse != nil || made.Before(before) || made.After(time.Now()) || !strings.HasSuffix(bundle.TokenData.SignedInAt, "Z") {
		t.Fatalf("signed in at %q, want now in UTC", bundle.TokenData.SignedInAt)
	}
	saved, _ := json.Marshal(auth.CreateTokenStorage(bundle))
	if !strings.Contains(string(saved), `"signed_in_at":"`+bundle.TokenData.SignedInAt+`"`) {
		t.Fatalf("token file %s, want when it was made", saved)
	}
	if SignedInAtText(time.Date(2026, 12, 2, 9, 30, 0, 123456789, time.FixedZone("x", 3600))) != "2026-12-02T08:30:00.123Z" {
		t.Fatal("a sign-in's time is not kept in UTC to the millisecond")
	}
}

// The carry's second attack (its probe of the check): only a 200 proves a carried token works. A
// 429, Anthropic's own or an HTML one from its edge before the token is looked at, a 408, a 5xx, a
// refusal of the account for its terms and no answer each prove nothing, and are never read as an
// ended token either; a 401 in the words of an ended token is, as what.
func TestDevyreOnlyA200ProvesACarriedTokenWorks(t *testing.T) {
	answer := func(status int, body string) *ClaudeAuth {
		devyreCounts(t, func(string) (int, string) { return status, body })
		return &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			t.Fatalf("unexpected %s %s: the count is the executor's", req.Method, req.URL)
			return nil, nil
		})}}
	}
	if status, ended := answer(http.StatusOK, `{"input_tokens":8}`).CheckLongLivedToken(context.Background(), "devyre-test-carried"); status != http.StatusOK || ended != "" {
		t.Fatalf("a 200 read as %d %q", status, ended)
	}
	for _, each := range []struct {
		status int
		body   string
	}{
		{http.StatusTooManyRequests, `{"type":"error","error":{"type":"rate_limit_error","message":"Number of request tokens has exceeded your per-minute rate limit"}}`},
		{http.StatusTooManyRequests, `<html><body>429 Too Many Requests</body></html>`},
		{http.StatusRequestTimeout, `{}`},
		{http.StatusServiceUnavailable, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`},
		{http.StatusForbidden, `{"type":"error","error":{"type":"permission_error","message":"We've updated our consumer terms. Please accept them in claude.ai to continue."}}`},
		{0, ``},
	} {
		status, ended := answer(each.status, each.body).CheckLongLivedToken(context.Background(), "devyre-test-carried")
		if status == http.StatusOK || ended != "" {
			t.Errorf("%d %.30q read as %d %q: want no proof either way", each.status, each.body, status, ended)
		}
	}
	revoked := `{"type":"error","error":{"type":"authentication_error","message":"OAuth token has been revoked. Please obtain a new token."}}`
	if status, ended := answer(http.StatusUnauthorized, revoked).CheckLongLivedToken(context.Background(), "devyre-test-carried"); status != http.StatusUnauthorized || ended != tokenrefresh.KindRevoked {
		t.Fatalf("a revoked token read as %d %q", status, ended)
	}
}

// Round 6 of Anvil's convenience audit, F1: the long-lived exchange is a login's, the same
// request to the same endpoint with the same headers, its body the login's with the year Claude
// Code's setup-token appends, last.
func TestDevyreALongLivedExchangeIsALoginsWithItsYear(t *testing.T) {
	type sent struct {
		url    string
		header http.Header
		body   string
	}
	var asked []sent
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != TokenURL {
			return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: req}, nil
		}
		raw, _ := io.ReadAll(req.Body)
		asked = append(asked, sent{req.URL.String(), req.Header.Clone(), string(raw)})
		return jsonResponse(req, `{"access_token":"devyre-test-token","refresh_token":"devyre-test-refresh","expires_in":31536000,"scope":"user:inference",
			"account":{"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","email_address":"user@example.com"}}`), nil
	})}}
	pkce := &PKCECodes{CodeVerifier: "verifier"}
	if _, err := auth.ExchangeCodeForTokensWithRedirect(context.Background(), "code", "state", pkce, ManualRedirectURI); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ExchangeCodeForLongLivedToken(context.Background(), "code", "state", pkce, ManualRedirectURI); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 {
		t.Fatalf("%d exchanges, want a login's and a long-lived one's", len(asked))
	}
	login, longLived := asked[0], asked[1]
	if login.url != longLived.url || !reflect.DeepEqual(login.header, longLived.header) {
		t.Fatalf("the long-lived exchange asked %s with %v, a login's %s with %v", longLived.url, longLived.header, login.url, login.header)
	}
	if want := strings.TrimSuffix(login.body, "}") + `,"expires_in":31536000}`; longLived.body != want {
		t.Fatalf("the long-lived exchange's body %s, want the login's with the year last: %s", longLived.body, want)
	}
}

// devyreForgetFirstAnswers makes the next answer of each kind the first since a start again.
func devyreForgetFirstAnswers(t *testing.T) {
	t.Helper()
	forget := func() {
		devyreFirstAnswers.Range(func(key, _ any) bool {
			devyreFirstAnswers.Delete(key)
			return true
		})
	}
	forget()
	t.Cleanup(forget)
}

// Round 6 of Anvil's convenience audit, F1: the first check, exchange and revocation since a start
// say what Anthropic answered, its status and a refusal's words, at info and never a token; the
// next ones of each kind say no more than before.
func TestDevyreTheFirstAnswersSinceAStartAreLogged(t *testing.T) {
	devyreForgetFirstAnswers(t)
	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)
	disabled := `{"type":"error","error":{"type":"permission_error","message":"This organization has been disabled."}}`
	devyreCounts(t, func(string) (int, string) { return http.StatusForbidden, disabled })
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case TokenURL:
			return &http.Response{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader(`{"error":"rate_limited","error_description":"Slow down"}`)), Header: make(http.Header), Request: req}, nil
		case RevokeURL:
			return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader(`{"error":"unsupported_token_type"}`)), Header: make(http.Header), Request: req}, nil
		}
		t.Fatalf("unexpected %s %s", req.Method, req.URL)
		return nil, nil
	})}}
	for range 2 {
		auth.CheckLongLivedToken(context.Background(), "devyre-test-carried")
		_, _ = auth.ExchangeCodeForLongLivedToken(context.Background(), "c", "s", &PKCECodes{CodeVerifier: "v"}, "")
		auth.RevokeLongLivedToken(context.Background(), "idx", "devyre-test-carried", "")
	}
	firsts := map[string]*logrus.Entry{}
	for _, entry := range hook.AllEntries() {
		for key, value := range entry.Data {
			if strings.Contains(fmt.Sprint(value), "devyre-test-carried") || strings.Contains(key, "token") && key != "token_type" {
				t.Fatalf("a token in the log: %s %v", entry.Message, entry.Data)
			}
		}
		if strings.Contains(entry.Message, "since this start answered") {
			if _, again := firsts[entry.Message]; again {
				t.Fatalf("%q logged twice", entry.Message)
			}
			firsts[entry.Message] = entry
		}
	}
	for message, want := range map[string]struct {
		status int
		words  string
	}{
		"claude long-lived token: the first check since this start answered":      {http.StatusForbidden, "This organization has been disabled."},
		"claude long-lived token: the first exchange since this start answered":   {http.StatusTooManyRequests, "Slow down"},
		"claude long-lived token: the first revocation since this start answered": {http.StatusBadRequest, "unsupported_token_type"},
	} {
		entry := firsts[message]
		if entry == nil {
			t.Fatalf("no %q line; lines: %v", message, firsts)
		}
		if entry.Level != logrus.InfoLevel || entry.Data["status"] != want.status || !strings.Contains(fmt.Sprint(entry.Data["words"]), want.words) {
			t.Fatalf("%q: %v %v, want info, status %d and words with %q", message, entry.Level, entry.Data, want.status, want.words)
		}
	}
}
