package management

// devyre: an account's read through api-call (its usage, its usage resets, its profile) that the
// provider's API refused, a 401 on the token it carried, renews that token once and is made again;
// what the last answer says of the token is the credential's, as a request's answer is
// (coreauth.Manager.RenewForRead, NoteReadRefused, NoteReadAnswered; devyre/README.md, "A read the
// API refuses"). Before, a supervising app asked ChatGPT for a refused token's resets every two
// minutes for hours while the credential was listed as fine.

import (
	"context"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/tidwall/gjson"
)

// devyreReadAnswer takes the upstream's answer to an api-call made with auth's token: a 401 renews
// the token once and makes the call again with the renewed one (send), and the last answer is noted
// against the token it was made with. A call made with no credential's token passes as it came.
func (h *Handler) devyreReadAnswer(ctx context.Context, auth *coreauth.Auth, token string, answer apiCallResponse, send func(string) (apiCallResponse, string, int)) (apiCallResponse, string, int) {
	// Only a call made with the credential's own access token says anything of it.
	if h == nil || h.authManager == nil || auth == nil || token == "" || tokenValueForAuth(auth) != token {
		return answer, "", 0
	}
	sent := auth
	if coreauth.ReadRefusedStatus(answer.StatusCode) {
		if renewed, ok := h.authManager.RenewForRead(ctx, auth); ok {
			if fresh := tokenValueForAuth(renewed); fresh != "" && fresh != token {
				again, failed, status := send(fresh)
				if failed != "" {
					return again, failed, status
				}
				answer, sent = again, renewed
			}
		}
	}
	switch {
	case coreauth.ReadRefusedStatus(answer.StatusCode):
		h.authManager.NoteReadRefused(ctx, sent, devyreRefusalWords(answer.Body))
	case answer.StatusCode >= http.StatusOK && answer.StatusCode < http.StatusMultipleChoices:
		h.authManager.NoteReadAnswered(ctx, sent)
	}
	return answer, "", 0
}

// devyreRefusalWords is what is kept of a refusal's body: the API's own message where it gives one
// (`error.message`, `detail`, `message`, `error`), else its code, safe for a log; never the whole
// body, which can carry account details.
func devyreRefusalWords(body string) string {
	if !gjson.Valid(body) {
		return ""
	}
	for _, path := range []string{"error.message", "detail", "message", "error", "error.code", "code"} {
		if value := gjson.Get(body, path); value.Type == gjson.String {
			if words := strings.TrimSpace(value.String()); words != "" {
				return logging.SafeDiagnosticForLog(words)
			}
		}
	}
	return ""
}
