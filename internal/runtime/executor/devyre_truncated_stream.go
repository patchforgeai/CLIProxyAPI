package executor

import "github.com/tidwall/gjson"

// devyreTruncatedStreamErr is a custom provider's stream that closed before its reply was over. The
// client is told, and the provider's key is not held for it: it is one connection's end, a custom
// provider has one key, and holding it refused the requests after. Upstream does both (4f2e52709,
// f013eb662).
//
// Claude Code was told nothing: the router ended the reply as a finished turn, so half an answer
// passed for the whole, and a tool call cut short for one never made.
type devyreTruncatedStreamErr struct{ statusErr }

func (devyreTruncatedStreamErr) IsRequestScoped() bool { return true }

// devyreChunkHasFinishReason reports whether a chunk says why the reply ended. A provider that says
// so and leaves [DONE] out has sent its reply whole.
func devyreChunkHasFinishReason(chunk []byte) bool {
	found := false
	gjson.GetBytes(chunk, "choices").ForEach(func(_, choice gjson.Result) bool {
		reason := choice.Get("finish_reason")
		found = reason.Type == gjson.String && reason.String() != ""
		return !found
	})
	return found
}
