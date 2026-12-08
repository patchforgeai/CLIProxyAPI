package logging

import (
	"strings"
	"testing"
)

// A refusal keeps its error's code and message and nothing else of its body: an account id, an
// address or a token beside them never survives (round 16 of Anvil's convenience audit, A6, A9).
func TestDevyreARefusalKeepsItsCodeAndMessageAndNothingElse(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"OpenAI's", `{"error":{"code":"token_revoked","message":"Your authentication token has been revoked.","type":"invalid_request_error"},"account_id":"acct_9f2c41d7e8","email":"lin@example.com"}`, "token_revoked: Your authentication token has been revoked."},
		{"Anthropic's", `{"type":"error","error":{"type":"authentication_error","message":"OAuth token has been revoked"},"request_id":"req_011"}`, "authentication_error: OAuth token has been revoked"},
		{"a code alone", `{"error":"invalid_token","organization":"org-31"}`, "invalid_token"},
		{"a detail alone", `{"detail":"Unauthorized","account":{"id":"acct_9f2c41d7e8"}}`, "Unauthorized"},
		{"a detail's code and message", `{"detail":{"code":"token_expired","message":"Provided authentication token is expired."},"account_id":"acct_9f2c41d7e8"}`, "token_expired: Provided authentication token is expired."},
		{"words that name a token", `{"error":{"code":"bad","message":"token=sk-ant-oat01-secret rejected"}}`, `bad: token="[REDACTED]" rejected`},
		{"no JSON", `<html>acct_9f2c41d7e8</html>`, ""},
		{"nothing named", `{"account_id":"acct_9f2c41d7e8"}`, ""},
	}
	for _, c := range cases {
		got := RefusalWords([]byte(c.body))
		if got != c.want {
			t.Fatalf("%s: %q, want %q", c.name, got, c.want)
		}
		for _, secret := range []string{"acct_9f2c41d7e8", "lin@example.com", "org-31", "sk-ant-oat01-secret", "req_011"} {
			if strings.Contains(got, secret) {
				t.Fatalf("%s: %q keeps %q", c.name, got, secret)
			}
		}
	}
}
