package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/codexaccountmodels"
)

// UnroutableModelError is the router's own answer to a model no credential
// serves (devyre): "unknown provider for model", as the OpenAI-shaped body the
// request paths send. It is decided here, before any credential is asked, so no
// retry, reconnect or credential rotation can change it.
//
// Upstream sends it as a plain error, and the Responses websocket keeps every
// model_not_found body from the client (clienterror.IsRequestFault treats one as
// a credential's capability gap, worth rotating): it closes the socket without a
// word, the client reconnects with the same request five times and only learns
// the reason over HTTP. Its type lets the websocket tell it apart
// (shouldExposeResponsesUpstreamError) and send it at once.
type UnroutableModelError struct {
	body string
}

// NewUnroutableModelError wraps the OpenAI-shaped body of the answer.
func NewUnroutableModelError(body string) *UnroutableModelError {
	return &UnroutableModelError{body: body}
}

func (e *UnroutableModelError) Error() string { return e.body }

// StatusCode is the status the HTTP paths answer it with.
func (e *UnroutableModelError) StatusCode() int { return http.StatusBadRequest }

// IsUnroutableModel reports whether err is, or wraps, the router's own
// "unknown provider for model" answer.
func IsUnroutableModel(err error) bool {
	var unroutable *UnroutableModelError
	return errors.As(err, &unroutable)
}

// ModelsNotKnownYetError is the router's answer to a model no credential serves
// while a credential of the accounts has no answer in this launch from its
// provider (devyre; claudeaccountmodels.Pending and the others): its lookups
// failed (no network yet as the computer woke) or none ran, so the model may
// still be one of its. A passing refusal, never "unknown provider for model":
// 503, code models_not_known_yet, Retry-After when the next lookup is due. On
// 2026-11-27 the router started with no network yet, and for the minute until it
// asked its accounts again it refused Claude Fable 5.2 as unknown; the session
// that asked for it failed on "Choose another model".
type ModelsNotKnownYetError struct {
	model   string
	retryIn time.Duration
}

// NewModelsNotKnownYetError is the refusal of model, worth sending again in
// retryIn.
func NewModelsNotKnownYetError(model string, retryIn time.Duration) *ModelsNotKnownYetError {
	return &ModelsNotKnownYetError{model: model, retryIn: retryIn}
}

func (e *ModelsNotKnownYetError) retrySeconds() int {
	return max(int(math.Ceil(e.retryIn.Seconds())), 1)
}

func (e *ModelsNotKnownYetError) Error() string {
	message := fmt.Sprintf("models_not_known_yet: the accounts' models are not known yet, so %s may still be served; the next look is in %ds", e.model, e.retrySeconds())
	data, err := json.Marshal(map[string]any{"error": map[string]any{
		"message":       message,
		"type":          "api_error",
		"code":          "models_not_known_yet",
		"param":         "model",
		"retry_seconds": e.retrySeconds(),
	}})
	if err != nil {
		return `{"error":{"message":"models_not_known_yet","type":"api_error","code":"models_not_known_yet"}}`
	}
	return string(data)
}

// StatusCode is the status the HTTP paths answer it with.
func (e *ModelsNotKnownYetError) StatusCode() int { return http.StatusServiceUnavailable }

// RetryAfter is the header that says when to send it again.
func (e *ModelsNotKnownYetError) RetryAfter() string { return strconv.Itoa(e.retrySeconds()) }

// IsModelsNotKnownYet reports whether err is, or wraps, the router's
// models_not_known_yet refusal.
func IsModelsNotKnownYet(err error) bool {
	var notKnown *ModelsNotKnownYetError
	return errors.As(err, &notKnown)
}

// ModelsPending reports whether a credential of the accounts has no answer from
// its provider in this launch, and the soonest one of them is asked again.
func ModelsPending() (bool, time.Duration) {
	pending := false
	soonest := time.Duration(0)
	for _, ask := range []func() (bool, time.Duration){
		claudeaccountmodels.IsPending,
		func() (bool, time.Duration) { return codexaccountmodels.IsPending("") },
		antigravityaccountmodels.IsPending,
	} {
		if each, retryIn := ask(); each {
			if !pending || retryIn < soonest {
				soonest = retryIn
			}
			pending = true
		}
	}
	return pending, soonest
}

// ModelsKnownHeader is the header a model list says with whether it is known:
// "true" once every enabled credential of the accounts it lists has answered in
// this launch, "false" while one has not (Pending). A client reads a list
// without it as a router older than it, which does not say.
const ModelsKnownHeader = "X-Models-Known"

// ModelsKnownValue is the header's value for a list whose accounts are pending
// as `pending` says.
func ModelsKnownValue(pending bool) string { return strconv.FormatBool(!pending) }
