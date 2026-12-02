package claude

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
)

// devyre: a long-lived token, what `claude setup-token` makes, asked for as Claude Code 2.1.296
// asks for it: no request reaches a real host (each is answered here).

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
	var proofs []string
	answer := map[string]int{"refresh_token": http.StatusOK, "access_token": http.StatusBadRequest}
	// The count's answer to the token before any revocation of it, and after one.
	before, after := http.StatusOK, http.StatusUnauthorized
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.URL.String() == CountTokensURL && req.Method == http.MethodPost:
			raw, _ := io.ReadAll(req.Body)
			if !strings.Contains(string(raw), `"messages"`) || !strings.Contains(req.Header.Get("Anthropic-Beta"), "token-counting") {
				t.Fatalf("a count asked as %s with betas %q", raw, req.Header.Get("Anthropic-Beta"))
			}
			proofs = append(proofs, req.Header.Get("Authorization"))
			status := before
			if len(asked) > 0 {
				status = after
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: req}, nil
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
	revoke := func(grant string) bool {
		asked, proofs = nil, nil
		return auth.RevokeLongLivedToken(context.Background(), "idx", "devyre-test-long-lived", grant)
	}
	if !revoke("devyre-test-grant") {
		t.Fatal("a token taken before its grant's revocation and refused after it reads as not ended")
	}
	want := `{"token":"devyre-test-grant","token_type_hint":"refresh_token","client_id":"` + ClientID + `"}`
	if len(asked) != 2 || asked[0].body != want || asked[1].hint != "access_token" || asked[1].token != "devyre-test-long-lived" {
		t.Fatalf("revocations %+v, want the grant's (%s) then the token's", asked, want)
	}
	if len(proofs) != 2 || proofs[0] != "Bearer devyre-test-long-lived" || proofs[1] != proofs[0] {
		t.Fatalf("proofs %v, want a count asked with the token before and after", proofs)
	}
	// A 200 and a token that still works: left.
	after = http.StatusOK
	if revoke("devyre-test-grant") {
		t.Fatal("a token that still works after its revocation reads as ended")
	}
	// A count refused while the token still works proves nothing: left.
	before, after = http.StatusForbidden, http.StatusForbidden
	if revoke("devyre-test-grant") {
		t.Fatal("a token the count never took reads as ended")
	}
	// No 200 at all: left, and nothing asked with the token after.
	before, after = http.StatusOK, http.StatusUnauthorized
	if revoke("") {
		t.Fatal("a refused revocation reads as ended")
	}
	if len(asked) != 1 || asked[0].hint != "access_token" || len(proofs) != 1 {
		t.Fatalf("revocations %+v, proofs %v; want the token's revocation alone, asked with it before", asked, proofs)
	}
	offline := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("no network")
	})}}
	if offline.RevokeLongLivedToken(context.Background(), "idx", "devyre-test-long-lived", "devyre-test-grant") {
		t.Fatal("no answer reads as ended")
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
