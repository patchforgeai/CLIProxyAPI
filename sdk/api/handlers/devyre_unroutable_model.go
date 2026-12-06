package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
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

// ModelsPending reports whether a credential of the accounts that may serve model
// has no answer from its provider in this launch, and how soon the soonest of
// them is asked again: Claude's for a Claude model, Codex's for an OpenAI one,
// Antigravity's for a Gemini one (ModelFamily), every provider's for a model
// of no family they name. Another provider's credential that has no answer says
// nothing of model: a Codex lookup that keeps failing never holds a Claude model
// as passing.
func ModelsPending(model string) (bool, time.Duration) {
	// Before the accounts' models are registered and their lookups started, every model is
	// pending, whatever family it names (DevyreAccountsModelsStarting).
	if accountsModelsStarting.Load() {
		return true, time.Second
	}
	pending := false
	soonest := time.Duration(0)
	for _, ask := range pendingAsks(ModelFamily(model)) {
		if each, retryIn := ask(); each {
			if !pending || retryIn < soonest {
				soonest = retryIn
			}
			pending = true
		}
	}
	return pending, soonest
}

// accountsModelsStarting is set while the service has not yet registered the accounts' models
// and started their lookups (DevyreAccountsModelsStarting).
var accountsModelsStarting atomic.Bool

// DevyreAccountsModelsStarting says the router's start has not yet registered the accounts'
// models nor started their lookups: the service opens its port first (sdk/cliproxy
// service_lifecycle.go, Run), and the learners say nothing until they are installed, so a model
// list then said it was known and a request for a model the accounts serve was refused as unknown
// (Anvil's round 3 audit, F1: on 2026-11-30 11:47:53Z a list read 53 ms before the router logged
// "the accounts list no Claude models yet" lacked every Claude model and said it was known).
// Until DevyreAccountsModelsStarted, every model is pending (ModelsPending): its lists say they are
// not known, and a model no credential serves yet is refused as passing, never as unknown.
func DevyreAccountsModelsStarting() { accountsModelsStarting.Store(true) }

// DevyreAccountsModelsStarted says the accounts' models are registered and their lookups started:
// each learner's own pending state says the rest (claudeaccountmodels.Pending).
func DevyreAccountsModelsStarted() { accountsModelsStarting.Store(false) }

// ModelFamily is the provider whose accounts learn their own models that a model id's family names
// (ModelsPending; the learners' models sent on trial): "claude" for Claude's, "codex" for OpenAI's
// (gpt…, codex…, o3 and the like), "antigravity" for Gemini's; "" for one none of them names.
func ModelFamily(model string) string {
	id := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.HasPrefix(id, "claude"):
		return "claude"
	case strings.HasPrefix(id, "gpt") || strings.HasPrefix(id, "codex") ||
		(len(id) > 1 && id[0] == 'o' && id[1] >= '0' && id[1] <= '9'):
		return "codex"
	case strings.HasPrefix(id, "gemini"):
		return "antigravity"
	default:
		return ""
	}
}

func pendingAsks(provider string) []func() (bool, time.Duration) {
	claude := claudeaccountmodels.IsPending
	codex := func() (bool, time.Duration) { return codexaccountmodels.IsPending("") }
	antigravity := antigravityaccountmodels.IsPending
	switch provider {
	case "claude":
		return []func() (bool, time.Duration){claude}
	case "codex":
		return []func() (bool, time.Duration){codex}
	case "antigravity":
		return []func() (bool, time.Duration){antigravity}
	default:
		return []func() (bool, time.Duration){claude, codex, antigravity}
	}
}

// ModelsKnownHeader is the header a model list says with whether it is known:
// "true" once every enabled credential of the accounts it lists has answered in
// this launch, "false" while one has not (Pending), and "backstop" while one has
// not past the backstop (ModelsKnownBackstop): known for a start to go, which
// should not wait any longer, but not for judging a refusal, which may still be
// the passing one. A client reads a list without it as a router older than it,
// which does not say.
const ModelsKnownHeader = "X-Models-Known"

// ModelsKnownBackstop is how long after the router's launch a list counts as
// known though a credential has no answer yet: one whose lookups keep failing
// (an outage of its provider's list, a time-out) would otherwise make every start
// that names a model the list lacks wait for it, every time. A request for such a
// model is still refused as passing while the credential has no answer
// (ModelsNotKnownYetError), and the client takes it up again. As long as a
// client that does not see the header waits (Anvil's MODELS_SETTLE_MS).
const ModelsKnownBackstop = 90 * time.Second

// launchedAt is when this router started: what the backstop counts from.
var launchedAt = time.Now()

// ModelsKnownValue is the header's value for a list whose accounts are pending
// as `pending` says: "true" once none is, "backstop" while one is past the
// backstop (the second attack's R6 on Anvil's start race: read as known, a
// start-up outage past 90 s was judged final after one look while the router
// still refused the model as passing), else "false".
func ModelsKnownValue(pending bool) string {
	switch {
	case !pending:
		return "true"
	case time.Since(launchedAt) >= ModelsKnownBackstop:
		return "backstop"
	default:
		return "false"
	}
}
