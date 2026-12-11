package openai

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/codexaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
)

// recordingCodexLearner records what the model list asked of it.
type recordingCodexLearner struct {
	mu    sync.Mutex
	asked []string
}

func (l *recordingCodexLearner) note(what string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked = append(l.asked, what)
}

func (l *recordingCodexLearner) Ensure(_ context.Context, version string) {
	l.note("ensure " + version)
}
func (l *recordingCodexLearner) Refresh(_ context.Context, version string) {
	l.note("refresh " + version)
}
func (l *recordingCodexLearner) Resolve(context.Context, string) bool { return false }

// A Codex client's list asked fresh (Anvil's menu opening) has OpenAI asked
// again for that client's version; any other asks what it always did.
func TestOpenAIModels_AListAskedFreshAsksOpenAIAgain(t *testing.T) {
	gin.SetMode(gin.TestMode)
	learner := &recordingCodexLearner{}
	codexaccountmodels.SetLearner(learner)
	t.Cleanup(func() { codexaccountmodels.SetLearner(nil) })
	handler := NewOpenAIAPIHandler(handlers.NewBaseAPIHandlers(&config.SDKConfig{}, nil))

	for _, fresh := range []bool{false, true} {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodGet, "/v1/models?client_version=0.177.1", nil)
		if fresh {
			c.Request.Header.Set("Cache-Control", "no-cache")
		}
		handler.OpenAIModels(c)
		if recorder.Code != http.StatusOK {
			t.Fatalf("fresh=%v: status %d: %s", fresh, recorder.Code, recorder.Body.String())
		}
	}
	if want := []string{"ensure 0.177.1", "refresh 0.177.1"}; !reflect.DeepEqual(learner.asked, want) {
		t.Fatalf("asked = %v, want %v", learner.asked, want)
	}
}
