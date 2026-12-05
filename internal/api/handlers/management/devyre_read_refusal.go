package management

// devyre: an account's read through api-call (its usage, its usage resets, its profile) that the
// provider's API refused, a 401 on the token it carried, renews that token once and is made again;
// what the last answer says of the token holds the credential's reads, never its requests
// (coreauth.Manager.RenewForRead, NoteReadRefused, NoteReadAnswered; devyre/README.md, "A read the
// API refuses"), and a read made while they are held is answered with that refusal at once
// (devyreReadHeld). Before, a supervising app asked ChatGPT for a refused token's resets every two
// minutes for hours.

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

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

// devyreReadHeld answers a read (a GET) made with auth's own token while the provider's API refuses
// its reads (coreauth.Manager.ReadHold): a 401 with the API's answer to the read that held them,
// `reads_held`, and a Retry-After at the hold's end, as the API's own refusal would be taken. Not a
// write (a reset used): that is the person's to try.
func (h *Handler) devyreReadHeld(method string, auth *coreauth.Auth, token string) (apiCallResponse, bool) {
	if h == nil || h.authManager == nil || auth == nil || method != http.MethodGet || token == "" || tokenValueForAuth(auth) != token {
		return apiCallResponse{}, false
	}
	until, answer, held := h.authManager.ReadHold(auth.ID, token)
	if !held {
		return apiCallResponse{}, false
	}
	body, errMarshal := json.Marshal(map[string]any{"error": map[string]string{"code": "reads_held", "message": answer}})
	if errMarshal != nil {
		return apiCallResponse{}, false
	}
	header := http.Header{}
	header.Set("Content-Type", "application/json")
	header.Set("Retry-After", strconv.Itoa(max(1, int(time.Until(until).Round(time.Second).Seconds()))))
	return apiCallResponse{StatusCode: http.StatusUnauthorized, Header: header, Body: string(body)}, true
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
