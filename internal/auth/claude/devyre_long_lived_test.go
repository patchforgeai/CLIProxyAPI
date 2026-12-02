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

// Ending a long-lived token asks Claude's revocation endpoint for its grant and the token, in
// the shape Claude Code's sign-out sends, and says whether an answer said one ended.
func TestDevyreALongLivedTokenIsRevokedAsClaudeCodeRevokes(t *testing.T) {
	type sent struct{ hint, token, body string }
	var asked []sent
	answer := map[string]int{"refresh_token": http.StatusOK, "access_token": http.StatusBadRequest}
	auth := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != RevokeURL || req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("unexpected %s %s", req.Method, req.URL)
		}
		raw, _ := io.ReadAll(req.Body)
		var request revokeRequest
		_ = json.Unmarshal(raw, &request)
		asked = append(asked, sent{request.TokenTypeHint, request.Token, string(raw)})
		return &http.Response{StatusCode: answer[request.TokenTypeHint], Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header), Request: req}, nil
	})}}
	if !auth.RevokeLongLivedToken(context.Background(), "idx", "devyre-test-long-lived", "devyre-test-grant") {
		t.Fatal("a grant revoked reads as not ended")
	}
	want := `{"token":"devyre-test-grant","token_type_hint":"refresh_token","client_id":"` + ClientID + `"}`
	if len(asked) != 2 || asked[0].body != want || asked[1].hint != "access_token" || asked[1].token != "devyre-test-long-lived" {
		t.Fatalf("revocations %+v, want the grant's (%s) then the token's", asked, want)
	}
	asked = nil
	if auth.RevokeLongLivedToken(context.Background(), "idx", "devyre-test-long-lived", "") {
		t.Fatal("a refused revocation reads as ended")
	}
	if len(asked) != 1 || asked[0].hint != "access_token" {
		t.Fatalf("revocations %+v, want the token's alone", asked)
	}
	offline := &ClaudeAuth{httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("no network")
	})}}
	if offline.RevokeLongLivedToken(context.Background(), "idx", "devyre-test-long-lived", "devyre-test-grant") {
		t.Fatal("no answer reads as ended")
	}
}
