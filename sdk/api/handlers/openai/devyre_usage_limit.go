package openai

import (
	"context"
	"errors"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// devyre: the router's refusal while every credential that serves the model is held for a limit (the
// model cooldown) is told to a Responses client in the form OpenAI gives a used-up plan: its
// error.type is usage_limit_reached and its error.resets_at says when the first hold ends, beside
// the code, reset_seconds and Retry-After it had. Codex ends a turn on a 429 of that type alone and
// says when to come back; any other it retries once Retry-After is over, however long that is
// (Codex 0.180.0, core/src/responses_retry.rs). See devyre/README.md, "A long limit ends a Codex
// turn at once".

// longestWaitedHold is the longest hold left as the retryable 429 it was. Codex waits out
// Retry-After and goes on with the turn by itself, which serves someone better than a turn ended
// over a short hold, such as the first ones after a 429 that named no reset; past two minutes a
// silent wait reads as a turn that hangs.
const longestWaitedHold = 2 * time.Minute

// usageLimitRefusal is a model cooldown in the form Codex reads as a used-up plan.
type usageLimitRefusal struct {
	body  string
	cause error
}

func (e *usageLimitRefusal) Error() string { return e.body }

func (e *usageLimitRefusal) Unwrap() error { return e.cause }

func isUsageLimitRefusal(err error) bool {
	var refusal *usageLimitRefusal
	return errors.As(err, &refusal) && refusal != nil
}

// asUsageLimitRefusal returns errMsg as a usage limit refusal when it is the router's model cooldown
// and its hold, at now, lasts longer than longestWaitedHold; any other errMsg as it is.
func asUsageLimitRefusal(errMsg *interfaces.ErrorMessage, now time.Time) *interfaces.ErrorMessage {
	if errMsg == nil || errMsg.DirectResponse || isUsageLimitRefusal(errMsg.Error) {
		return errMsg
	}
	hold, ok := coreauth.DevyreModelCooldownLeft(errMsg.Error)
	if !ok {
		return errMsg
	}
	body, ok := usageLimitBody(errMsg.Error.Error(), hold, now)
	if !ok {
		return errMsg
	}
	refusal := *errMsg
	refusal.Error = &usageLimitRefusal{body: body, cause: errMsg.Error}
	return &refusal
}

// usageLimitBody is the model cooldown's body as a usage limit whose hold, at now, lasts hold; false
// for a hold no longer than longestWaitedHold, and for a body that is not the model cooldown's.
func usageLimitBody(body string, hold time.Duration, now time.Time) (string, bool) {
	if hold <= longestWaitedHold || !gjson.Valid(body) || gjson.Get(body, "error.code").String() != "model_cooldown" {
		return "", false
	}
	typed, errType := sjson.Set(body, "error.type", "usage_limit_reached")
	if errType != nil {
		return "", false
	}
	// Rounded up: a client back at that second finds the hold over.
	timed, errReset := sjson.Set(typed, "error.resets_at", now.Add(hold+time.Second-time.Nanosecond).Unix())
	if errReset != nil {
		return "", false
	}
	return timed, true
}

// WriteErrorResponse writes the error of a Responses request over HTTP, compaction's included: a
// long model cooldown as a usage limit (asUsageLimitRefusal), anything else as the base handler does.
func (h *OpenAIResponsesAPIHandler) WriteErrorResponse(c *gin.Context, errMsg *interfaces.ErrorMessage) {
	h.BaseAPIHandler.WriteErrorResponse(c, asUsageLimitRefusal(errMsg, time.Now()))
}

// lastUsageLimitError is an upstream's usage limit, in its own words, that no other credential can
// serve the request past: a websocket client is told it, for a reconnect would only meet it again.
// Beside a credential that serves, the socket closes unsaid and the reconnect lands on that one.
type lastUsageLimitError struct{ error }

func (e lastUsageLimitError) Unwrap() error { return e.error }

func isLastUsageLimitError(err error) bool {
	var last lastUsageLimitError
	return errors.As(err, &last)
}

// isLastUsageLimit reports whether errMsg is the usage limit credential authID met, with no other
// credential to serve model now, as selection would find it.
func (h *OpenAIResponsesAPIHandler) isLastUsageLimit(ctx context.Context, errMsg *interfaces.ErrorMessage, model, authID string) bool {
	if h == nil || h.AuthManager == nil || errMsg == nil || !coreauth.DevyreUsageLimitReached(errMsg.Error) {
		return false
	}
	providerSet, _ := responsesWebsocketProviderSetForModel(responsesWebsocketResolvedModelName(model))
	providers := make([]string, 0, len(providerSet))
	for provider := range providerSet {
		providers = append(providers, provider)
	}
	return !h.AuthManager.DevyreAnotherServes(ctx, providers, model, authID)
}

func (o responsesWebsocketForwardOptions) withLastUsageLimit(errMsg *interfaces.ErrorMessage) *interfaces.ErrorMessage {
	if o.limitIsLast == nil || !o.limitIsLast(errMsg) {
		return errMsg
	}
	last := *errMsg
	last.Error = lastUsageLimitError{errMsg.Error}
	return &last
}
