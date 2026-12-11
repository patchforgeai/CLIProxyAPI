package claude

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
)

// recordingClaudeLearner records what the model list asked of it.
type recordingClaudeLearner struct {
	mu    sync.Mutex
	asked []string
}

func (l *recordingClaudeLearner) note(what string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked = append(l.asked, what)
}

func (l *recordingClaudeLearner) Ensure(context.Context)               { l.note("ensure") }
func (l *recordingClaudeLearner) Refresh(context.Context)              { l.note("refresh") }
func (l *recordingClaudeLearner) Resolve(context.Context, string) bool { return false }

// A Claude client's list asked fresh (Anvil's menu opening) has Anthropic asked
// again; any other asks what it always did.
func TestClaudeModels_AListAskedFreshAsksAnthropicAgain(t *testing.T) {
	gin.SetMode(gin.TestMode)
	learner := &recordingClaudeLearner{}
	claudeaccountmodels.SetLearner(learner)
	t.Cleanup(func() { claudeaccountmodels.SetLearner(nil) })

	for _, fresh := range []bool{false, true} {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
		c.Request.Header.Set("Anthropic-Version", "2023-06-01")
		if fresh {
			c.Request.Header.Set("Cache-Control", "no-cache")
		}
		NewClaudeCodeAPIHandler(&handlers.BaseAPIHandler{}).ClaudeModels(c)
		if recorder.Code != http.StatusOK {
			t.Fatalf("fresh=%v: status %d: %s", fresh, recorder.Code, recorder.Body.String())
		}
	}
	if want := []string{"ensure", "refresh"}; !reflect.DeepEqual(learner.asked, want) {
		t.Fatalf("asked = %v, want %v", learner.asked, want)
	}
}
