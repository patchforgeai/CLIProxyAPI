package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// devyre: an account's read through api-call that the provider's API refused renews the token once
// and is made again, and a last refusal holds the account's reads (devyre_read_refusal.go; round 9
// of Anvil's convenience audit, X-A1: a Mac's ChatGPT account's resets were refused every 2 minutes
// for hours while nothing renewed it; round 10, A/B's F3: reads only, never its requests).

// renewingExecutor stands in for a provider's executor: each renewal hands out the next token.
type renewingExecutor struct {
	mu       sync.Mutex
	tokens   []string
	renewals int
	refuse   bool
}

func (e *renewingExecutor) Identifier() string { return "codex" }

func (e *renewingExecutor) Execute(context.Context, *coreauth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}

func (e *renewingExecutor) ExecuteStream(context.Context, *coreauth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	return nil, nil
}

func (e *renewingExecutor) Refresh(_ context.Context, auth *coreauth.Auth) (*coreauth.Auth, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.renewals++
	if e.refuse {
		// OpenAI's token endpoint refusing the refresh token: the sign-in ends.
		return nil, &coreauth.Error{HTTPStatus: http.StatusUnauthorized, Message: "refresh_token_invalidated"}
	}
	auth.Metadata["access_token"] = e.tokens[min(e.renewals-1, len(e.tokens)-1)]
	return auth, nil
}

func (e *renewingExecutor) CountTokens(context.Context, *coreauth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}

func (e *renewingExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, nil
}

func (e *renewingExecutor) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.renewals
}

// readRefusalFixture is a ChatGPT credential holding a token the stand-in for chatgpt.com refuses
// ("stale-token"), and the stand-in, which takes the tokens in accepted.
func readRefusalFixture(t *testing.T, executor *renewingExecutor, accepted ...string) (*Handler, *coreauth.Manager, string, string, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		seen = append(seen, token)
		mu.Unlock()
		for _, ok := range accepted {
			if token == ok {
				_, _ = w.Write([]byte(`{"available_count":0,"credits":[]}`))
				return
			}
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"Your authentication token has been invalidated. Please try signing in again.","code":"token_invalidated"}}`))
	}))
	t.Cleanup(upstream.Close)

	manager := coreauth.NewManager(nil, &coreauth.RoundRobinSelector{}, nil)
	manager.RegisterExecutor(executor)
	auth := &coreauth.Auth{
		ID:       "codex-reads.json",
		Provider: "codex",
		Metadata: map[string]any{
			"type":          "codex",
			"access_token":  "stale-token",
			"refresh_token": "refresh-token",
			"expired":       time.Now().Add(5 * 24 * time.Hour).UTC().Format(time.RFC3339),
		},
	}
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatalf("register: %v", err)
	}
	return &Handler{cfg: &config.Config{}, authManager: manager}, manager, auth.EnsureIndex(), upstream.URL, &seen
}

// callResets asks for the credential's resets list through api-call, as Anvil's server does.
func callResets(t *testing.T, h *Handler, authIndex, url string) int {
	t.Helper()
	return callResetsAnswer(t, h, authIndex, url).StatusCode
}

// callResetsAnswer is callResets' whole answer.
func callResetsAnswer(t *testing.T, h *Handler, authIndex, url string) apiCallResponse {
	t.Helper()
	router := gin.New()
	router.POST("/", h.APICall)
	payload, _ := json.Marshal(map[string]any{
		"auth_index": authIndex,
		"method":     "GET",
		"url":        url + "/backend-api/wham/rate-limit-reset-credits",
		"header":     map[string]string{"Authorization": "Bearer $TOKEN$", "Originator": "Codex Desktop"},
	})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(payload)))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("api-call answered %d: %s", recorder.Code, recorder.Body.String())
	}
	var answer apiCallResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); err != nil {
		t.Fatalf("api-call's answer: %v", err)
	}
	return answer
}

func TestDevyreAnAPICallTheAPIRefusedRenewsTheTokenOnceAndAsksAgain(t *testing.T) {
	executor := &renewingExecutor{tokens: []string{"fresh-token"}}
	h, manager, index, url, seen := readRefusalFixture(t, executor, "fresh-token")
	if status := callResets(t, h, index, url); status != http.StatusOK {
		t.Fatalf("the read answered %d, want the renewed token's 200", status)
	}
	if executor.count() != 1 || len(*seen) != 2 || (*seen)[1] != "fresh-token" {
		t.Fatalf("%d renewals, upstream saw %v: want one renewal and the read again with its token", executor.count(), *seen)
	}
	current, _ := manager.GetByID("codex-reads.json")
	if status := coreauth.SignInListedStatusOf(current, time.Now()); status.State != coreauth.SignInFine || current.Unavailable {
		t.Fatalf("listed %+v (unavailable %v), want fine", status, current.Unavailable)
	}
}

// Refused again after its renewal, the account's reads are held, never its requests (round 10 of
// Anvil's convenience audit, A/B's F3): nothing is listed, and a read while they are held is
// answered with the refusal at once, chatgpt.com asked nothing and nothing renewed.
func TestDevyreAnAPICallRefusedAgainAfterTheRenewalHoldsTheAccountsReads(t *testing.T) {
	executor := &renewingExecutor{tokens: []string{"fresh-token"}}
	h, manager, index, url, seen := readRefusalFixture(t, executor)
	if status := callResets(t, h, index, url); status != http.StatusUnauthorized {
		t.Fatalf("the read answered %d, want the API's 401", status)
	}
	current, _ := manager.GetByID("codex-reads.json")
	if status := coreauth.SignInListedStatusOf(current, time.Now()); status.State != coreauth.SignInFine || current.Unavailable {
		t.Fatalf("listed %+v (unavailable %v), want fine: a read proves no request's refusal", status, current.Unavailable)
	}
	if !coreauth.ReadsHeld(current, time.Now()) {
		t.Fatal("its reads are not held")
	}
	// Asked again while held: answered at once with the refusal and when to ask again.
	answer := callResetsAnswer(t, h, index, url)
	if answer.StatusCode != http.StatusUnauthorized || !strings.Contains(answer.Body, "reads_held") ||
		!strings.Contains(answer.Body, "invalidated") || http.Header(answer.Header).Get("Retry-After") == "" ||
		usageCacheLabel(answer) != usageCacheBackoff {
		t.Fatalf("the held read answered %d %q (Retry-After %q)", answer.StatusCode, answer.Body, http.Header(answer.Header).Get("Retry-After"))
	}
	if executor.count() != 1 || len(*seen) != 2 {
		t.Fatalf("%d renewals, %d upstream reads: want one renewal and nothing asked while held", executor.count(), len(*seen))
	}
}

func TestDevyreAnAPICallsRenewalTheTokenEndpointRefusesEndsTheSignIn(t *testing.T) {
	executor := &renewingExecutor{refuse: true}
	h, manager, index, url, _ := readRefusalFixture(t, executor)
	if status := callResets(t, h, index, url); status != http.StatusUnauthorized {
		t.Fatalf("the read answered %d", status)
	}
	ended, _ := manager.GetByID("codex-reads.json")
	if status := coreauth.SignInListedStatusOf(ended, time.Now()); status.State != coreauth.SignInEnded {
		t.Fatalf("listed %+v, want ended by the token endpoint's refusal", status)
	}
}
