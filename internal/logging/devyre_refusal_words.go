package logging

import (
	"strings"

	"github.com/tidwall/gjson"
)

// devyre: what is kept of an API's refusal of an account's read (its usage, its usage resets, its
// model catalog): the error's code and its message, never the rest of the body, which can carry
// the account's details (its id, its address, its plan). Before round 16 of Anvil's convenience
// audit (A6, A9) a model catalog's refusal kept its status alone, and the router's line said
// "unauthorized" of a token OpenAI said was revoked.

// RefusalWords are an API refusal's words for a log or a listing: its error's code and message
// ("token_revoked: Your token was revoked"), either alone where the other is missing, each through
// SafeDiagnosticForLog; "" for a body that is no JSON or names neither. The code is read from
// `error.code`, `error.type`, a string `error`, `detail.code` or a top-level `code`; the message
// from `error.message`, a string `detail`, `detail.message`, `message` or `error_description`.
// Nothing else of the body is kept.
func RefusalWords(body []byte) string {
	if !gjson.ValidBytes(body) {
		return ""
	}
	first := func(paths ...string) string {
		for _, path := range paths {
			if value := gjson.GetBytes(body, path); value.Type == gjson.String {
				if words := strings.TrimSpace(value.String()); words != "" {
					return SafeDiagnosticForLog(words)
				}
			}
		}
		return ""
	}
	code := first("error.code", "error.type", "error", "detail.code", "code")
	message := first("error.message", "detail", "detail.message", "message", "error_description")
	switch {
	case code != "" && message != "" && !strings.EqualFold(code, message):
		return code + ": " + message
	case message != "":
		return message
	default:
		return code
	}
}
