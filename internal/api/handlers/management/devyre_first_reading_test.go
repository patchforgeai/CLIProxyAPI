package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quotareading"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// replyingExecutor answers each request as Claude answers the account's: refused for its
// organization, or with its weekly limit in the headers.
type replyingExecutor struct {
	coreauth.ProviderExecutor
	refused bool
	bodies  []string
}

func (*replyingExecutor) Identifier() string { return "claude" }

func (e *replyingExecutor) Execute(ctx context.Context, _ *coreauth.Auth, req cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.bodies = append(e.bodies, string(req.Payload))
	if e.refused {
		return cliproxyexecutor.Response{}, &coreauth.Error{
			HTTPStatus: http.StatusForbidden,
			Message:    `{"type":"error","error":{"type":"permission_error","message":"OAuth authentication is currently not allowed for this organization."}}`,
		}
	}
	logging.SetResponseHeaders(ctx, http.Header{
		"Anthropic-Ratelimit-Unified-7d-Utilization": {"0"},
		"Anthropic-Ratelimit-Unified-7d-Reset":       {strconv.FormatInt(time.Now().Add(49*time.Minute).Unix(), 10)},
	})
	return cliproxyexecutor.Response{}, nil
}

// The app asks for the first reading of an account no request reached: one request of one token
// through the account's executor, whose reply the readings list from then on. A refusal of the
// account is listed as such, never as an account that serves.
func TestDevyreAnAccountsFirstReadingIsAskedForAndListed(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)
	authDir := t.TempDir()
	name := "claude-0a1b2c3d-first@example.com.json"
	refusedName := "claude-0a1b2c3d-refused@example.com.json"
	token := func() map[string]any {
		return map[string]any{"type": "claude", "access_token": "a", coreauth.MetadataLongLived: true}
	}
	manager := devyreLongLivedFile(t, authDir, name, token())
	devyreLongLivedFileIn(t, manager, authDir, refusedName, token())
	t.Cleanup(func() {
		quotareading.Default().Forget(name)
		quotareading.Default().Forget(refusedName)
		manager.StopAutoRefresh()
	})
	executor := &replyingExecutor{}
	manager.RegisterExecutor(executor)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	index := func(name string) string {
		auth, _ := manager.GetByID(name)
		return auth.EnsureIndex()
	}
	ask := func(body string) (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodPost, "/v8/management/routing/quota-readings/ask", strings.NewReader(body))
		ctx.Request.Header.Set("Content-Type", "application/json")
		h.AskRoutingQuotaReading(ctx)
		var answer map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		return rec.Code, answer
	}

	code, answer := ask(`{"auth_index":"` + index(name) + `"}`)
	if code != http.StatusOK || answer["status"] != "read" || answer["upstream_status"] != float64(http.StatusOK) {
		t.Fatalf("asked: %d %v, want read, 200", code, answer)
	}
	if len(executor.bodies) != 1 || !strings.Contains(executor.bodies[0], `"max_tokens":1`) {
		t.Fatalf("sent %v, want one request of one token", executor.bodies)
	}
	read, _ := manager.GetByID(name)
	view := coreauth.ViewExpiringFirst(read, "", quotareading.Default(), time.Now(), quotareading.Thresholds{})
	if windows := view.Reading.Windows; len(windows) != 1 || windows[0].ID != "7d" || windows[0].Source != quotareading.SourceHeader {
		t.Fatalf("read %+v, want its weekly limit from its reply", windows)
	}
	// Its reading is there: the answer says so with nothing sent.
	if code, answer = ask(`{"auth_index":"` + index(name) + `"}`); code != http.StatusOK || answer["status"] != "read" || answer["upstream_status"] != nil || len(executor.bodies) != 1 {
		t.Fatalf("asked again: %d %v after %d requests, want its reading, nothing sent", code, answer, len(executor.bodies))
	}

	executor.refused = true
	if code, answer = ask(`{"auth_index":"` + index(refusedName) + `"}`); code != http.StatusOK || answer["status"] != "unread" || answer["upstream_status"] != float64(http.StatusForbidden) {
		t.Fatalf("asked of a refused account: %d %v, want unread, 403", code, answer)
	}
	refused, _ := manager.GetByID(refusedName)
	entry := gin.H{}
	devyreAddSignIn(entry, refused)
	held, _ := entry["organization_held"].(gin.H)
	if held["since"] == nil || held["next_try_at"] == nil || entry["terms_held"] != nil {
		t.Fatalf("listed %v, want held for its organization, its next try with it", entry)
	}
	// Held, it is asked nothing more until the router's own question.
	if code, answer = ask(`{"auth_index":"` + index(refusedName) + `"}`); code != http.StatusConflict || answer["error"] != "not_asked" {
		t.Fatalf("asked while held: %d %v, want 409 not_asked", code, answer)
	}

	if code, _ = ask(`{"auth_index":"nope"}`); code != http.StatusNotFound {
		t.Fatalf("unknown credential: %d, want 404", code)
	}
	if code, _ = ask(`{}`); code != http.StatusBadRequest {
		t.Fatalf("no index: %d, want 400", code)
	}
}
