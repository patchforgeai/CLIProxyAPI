package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeaccountmodels"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// pendingLearner is a Claude learner whose accounts have not all answered in
// this launch (claudeaccountmodels.Pending) until `answered`.
type pendingLearner struct {
	answered bool
	resolved int
}

func (l *pendingLearner) Ensure(context.Context) {}

func (l *pendingLearner) Resolve(context.Context, string) bool {
	l.resolved++
	return false
}

func (l *pendingLearner) Pending() (bool, time.Duration) {
	if l.answered {
		return false, 0
	}
	return true, 7 * time.Second
}

// On 2026-11-27 the router started with no network yet; its accounts' lookups
// failed, and for the minute until it asked again it refused Claude Fable 5.2 as
// unknown. While an account has no answer, such a model is refused as passing.
func TestGetRequestDetails_AModelNobodyServesWhileTheAccountsArePendingIsPassing(t *testing.T) {
	learner := &pendingLearner{}
	claudeaccountmodels.SetLearner(learner)
	t.Cleanup(func() { claudeaccountmodels.SetLearner(nil) })

	handler := NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, coreauth.NewManager(nil, nil, nil))
	_, _, errMsg := handler.getRequestDetails("claude-devyre-not-listed-yet")
	if errMsg == nil || errMsg.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("errMsg = %+v, want a 503", errMsg)
	}
	if !IsModelsNotKnownYet(errMsg.Error) || IsUnroutableModel(errMsg.Error) {
		t.Fatalf("error %T is not the passing refusal", errMsg.Error)
	}
	if !IsModelsNotKnownYet(fmt.Errorf("wrapped: %w", errMsg.Error)) {
		t.Fatal("a wrapped refusal is still recognised")
	}
	if learner.resolved != 1 {
		t.Fatalf("resolved %d times, want the accounts asked first", learner.resolved)
	}
	var body struct {
		Error struct {
			Code         string `json:"code"`
			RetrySeconds int    `json:"retry_seconds"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(errMsg.Error.Error()), &body); err != nil {
		t.Fatalf("body %q: %v", errMsg.Error.Error(), err)
	}
	if body.Error.Code != "models_not_known_yet" || body.Error.RetrySeconds != 7 {
		t.Fatalf("body = %+v", body)
	}

	// Written with when to send it again.
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	handler.WriteErrorResponse(c, errMsg)
	if recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get("Retry-After") != "7" {
		t.Fatalf("status %d, Retry-After %q", recorder.Code, recorder.Header().Get("Retry-After"))
	}

	// Once every account has answered, a model nobody serves is unknown.
	learner.answered = true
	_, _, errMsg = handler.getRequestDetails("claude-devyre-not-listed-yet")
	if errMsg == nil || errMsg.StatusCode != http.StatusBadRequest || !IsUnroutableModel(errMsg.Error) {
		t.Fatalf("errMsg = %+v, want the unknown model's 400", errMsg)
	}
}

// Anvil's round 3 audit (F1): the router opens its port before it registers the accounts' models
// and starts their lookups, and no learner said anything meanwhile: on 2026-11-30 11:47:53Z a list
// lacking every Claude model said it was known, and a request then was refused as unknown. Until
// the accounts' models start, every model is pending, of every family.
func TestGetRequestDetails_BeforeTheAccountsModelsStartEveryModelIsPassing(t *testing.T) {
	claudeaccountmodels.SetLearner(nil)
	DevyreAccountsModelsStarting()
	t.Cleanup(DevyreAccountsModelsStarted)

	handler := NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, coreauth.NewManager(nil, nil, nil))
	for _, model := range []string{"claude-opus-5-5", "gpt-6.2-astra", "gemini-3-pro", "kimi-k2"} {
		_, _, errMsg := handler.getRequestDetails(model)
		if errMsg == nil || errMsg.StatusCode != http.StatusServiceUnavailable || !IsModelsNotKnownYet(errMsg.Error) {
			t.Fatalf("%s: errMsg = %+v, want the passing 503", model, errMsg)
		}
	}
	pending, retryIn := ModelsPending("")
	if !pending || retryIn != time.Second || ModelsKnownValue(pending) != "false" {
		t.Fatalf("pending=%v retryIn=%v: the lists say they are not known yet", pending, retryIn)
	}

	// Started, with no learner that says otherwise: a model nobody serves is unknown.
	DevyreAccountsModelsStarted()
	_, _, errMsg := handler.getRequestDetails("claude-opus-5-5")
	if errMsg == nil || errMsg.StatusCode != http.StatusBadRequest || !IsUnroutableModel(errMsg.Error) {
		t.Fatalf("errMsg = %+v, want the unknown model's 400", errMsg)
	}
}

func TestModelsPending_WithoutALearnerThatSaysNothingIsPending(t *testing.T) {
	claudeaccountmodels.SetLearner(nil)
	if pending, _ := ModelsPending("claude-fable-5-2"); pending {
		t.Fatal("no learner, nothing pending")
	}
	// A learner from before Pending says nothing either.
	claudeaccountmodels.SetLearner(oldLearner{})
	t.Cleanup(func() { claudeaccountmodels.SetLearner(nil) })
	if pending, _ := ModelsPending("claude-fable-5-2"); pending {
		t.Fatal("a learner that cannot tell is not pending")
	}
	if ModelsKnownValue(true) != "false" || ModelsKnownValue(false) != "true" {
		t.Fatal("the header says known as the opposite of pending")
	}
	if IsModelsNotKnownYet(errors.New("models_not_known_yet")) {
		t.Fatal("only the router's own refusal is one, not its words")
	}
}

type oldLearner struct{}

func (oldLearner) Ensure(context.Context)               {}
func (oldLearner) Resolve(context.Context, string) bool { return false }

// The second attack on the start race (2026-11-28): one provider's credential with
// no answer held every other provider's unknown model as passing. Pending is the
// provider's whose family the model names.
func TestModelsPending_IsTheProviderOfTheModel(t *testing.T) {
	learner := &pendingLearner{}
	claudeaccountmodels.SetLearner(learner)
	t.Cleanup(func() { claudeaccountmodels.SetLearner(nil) })
	if pending, _ := ModelsPending("claude-fable-5-2"); !pending {
		t.Fatal("a Claude model waits on the Claude accounts")
	}
	for _, model := range []string{"gpt-6.2-astra", "o4-mini", "codex-mini-latest", "gemini-4-neon"} {
		if pending, _ := ModelsPending(model); pending {
			t.Fatalf("%s is no Claude account's: it does not wait on one", model)
		}
	}
	// A model of no family the accounts name may be any provider's.
	if pending, _ := ModelsPending("mystery-1"); !pending {
		t.Fatal("a model of no family waits on every provider's accounts")
	}
	handler := NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, coreauth.NewManager(nil, nil, nil))
	if _, _, errMsg := handler.getRequestDetails("gpt-devyre-not-listed"); errMsg == nil ||
		errMsg.StatusCode != http.StatusBadRequest || !IsUnroutableModel(errMsg.Error) {
		t.Fatalf("an OpenAI model while only Claude's accounts are pending: %+v, want unknown", errMsg)
	}
}

// A credential whose lookups keep failing would make every start that names a
// model the list lacks wait for it: past the backstop the list says it is known,
// and a request for such a model is still the passing refusal.
func TestModelsKnownValue_PastTheBackstopTheListIsKnown(t *testing.T) {
	was := launchedAt
	t.Cleanup(func() { launchedAt = was })
	launchedAt = time.Now()
	if ModelsKnownValue(true) != "false" {
		t.Fatal("pending within the backstop: not known")
	}
	launchedAt = time.Now().Add(-ModelsKnownBackstop)
	// Known for a start to go, said apart from known: a refusal may still be the passing one.
	if ModelsKnownValue(true) != "backstop" {
		t.Fatal("pending past the backstop: known for starts, by the backstop alone")
	}
	if ModelsKnownValue(false) != "true" {
		t.Fatal("none pending: known")
	}
	learner := &pendingLearner{}
	claudeaccountmodels.SetLearner(learner)
	t.Cleanup(func() { claudeaccountmodels.SetLearner(nil) })
	handler := NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, coreauth.NewManager(nil, nil, nil))
	if _, _, errMsg := handler.getRequestDetails("claude-devyre-not-listed-yet"); errMsg == nil ||
		!IsModelsNotKnownYet(errMsg.Error) {
		t.Fatalf("past the backstop, a model a pending account may serve: %+v, want the passing refusal", errMsg)
	}
}
