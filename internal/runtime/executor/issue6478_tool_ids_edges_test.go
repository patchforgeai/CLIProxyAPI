package executor

import (
	"regexp"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/tidwall/gjson"
)

func TestIssue6478_ClaudeLegacyEncodingCollision(t *testing.T) {
	ids := []string{issue6478Calls[0].id, issue6478Calls[1].id, "cpa_tid_v1_V3JpdGU6MSNlMWYwZGE4MTE0MzY0OWYzYTM3OGQyNGFmNmZjM2VjOQ", "call_8jAZYBK5veMdr1DD2DqObARK"}
	for _, stream := range []bool{false, true} {
		body := executeClaudeContextManagementRequest(t, &config.Config{}, issue6478History(ids), stream)
		uses := gjson.GetBytes(body, "messages.1.content").Array()
		results := gjson.GetBytes(body, "messages.2.content").Array()
		if len(uses) != 4 || len(results) != 4 {
			t.Fatalf("history lost calls/results: %s", body)
		}
		seen := make(map[string]bool)
		for i, use := range uses {
			id := use.Get("id").String()
			if !regexp.MustCompile(`^[a-zA-Z0-9_-]+$`).MatchString(id) || seen[id] {
				t.Errorf("legacy normalization produced invalid or colliding ID %q (stream=%v)", id, stream)
			}
			seen[id] = true
			if results[i].Get("tool_use_id").String() != id {
				t.Errorf("legacy collision mapping broke pair[%d]", i)
			}
			if i >= 2 && id != ids[i] {
				t.Errorf("legal/encoded history ID was re-encoded: %q, want %q", id, ids[i])
			}
		}
		// Repairing a repaired transcript must be byte-stable at schema ID fields.
		again := executeClaudeContextManagementRequest(t, &config.Config{}, body, stream)
		if gjson.GetBytes(again, "messages.1.content").Raw != gjson.GetBytes(body, "messages.1.content").Raw {
			t.Errorf("history ID repair is not idempotent")
		}
	}
}
