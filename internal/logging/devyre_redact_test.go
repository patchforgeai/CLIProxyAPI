package logging

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

func formatted(t *testing.T, level log.Level, message string, fields log.Fields) string {
	t.Helper()
	entry := log.NewEntry(log.StandardLogger()).WithFields(fields)
	entry.Level = level
	entry.Message = message
	entry.Time = time.Now()
	out, err := (&LogFormatter{}).Format(entry)
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	return string(out)
}

func TestACredentialsNamesBecomeItsLabelInEveryForm(t *testing.T) {
	path := `C:\Users\zeta\AppData\Roaming\Anvil\router\auths\claude-Lin.Okafor@example.com.json`
	NameCredential("claude-lin.okafor@example.com.json", "claude 0f1e2d3c4b5a6978",
		path, "claude-Lin.Okafor@example.com.json", "claude-lin.okafor@example.com.json", "Lin.Okafor@example.com")
	for _, line := range []string{
		formatted(t, log.DebugLevel, "pick auth=claude-lin.okafor@example.com.json", nil),
		formatted(t, log.InfoLevel, "auth file changed (WRITE): claude-Lin.Okafor@example.com.json, processing incrementally", nil),
		formatted(t, log.WarnLevel, "persist failed", log.Fields{"credential": path, "auth_id": "claude-lin.okafor@example.com.json"}),
		formatted(t, log.ErrorLevel, "open "+strings.ReplaceAll(path, `\`, "/")+": access denied", nil),
		formatted(t, log.InfoLevel, "GET /v0/management/auth-files?name=claude-Lin.Okafor%40example.com.json", nil),
		formatted(t, log.InfoLevel, "signed in as lin.okafor@example.com", nil),
	} {
		if strings.Contains(strings.ToLower(line), "okafor") || strings.Contains(line, AddressMark) {
			t.Errorf("want the label alone: %s", line)
		}
		if !strings.Contains(line, "claude 0f1e2d3c4b5a6978") {
			t.Errorf("want the label: %s", line)
		}
	}
	if quoted := formatted(t, log.WarnLevel, "x", log.Fields{"credential": path}); !strings.Contains(quoted, `credential="claude 0f1e2d3c4b5a6978"`) {
		t.Errorf("a quoted path is replaced whole: %s (quoted %s)", quoted, strconv.Quote(path))
	}
}

func TestAnAddressTwoCredentialsShareNamesNeither(t *testing.T) {
	NameCredential("claude-rui.tanaka@example.org.json", "claude 1111111111111111", "claude-rui.tanaka@example.org.json", "rui.tanaka@example.org")
	NameCredential("codex-rui.tanaka@example.org-pro.json", "codex 2222222222222222", "codex-rui.tanaka@example.org-pro.json", "rui.tanaka@example.org")
	line := Redact("files claude-rui.tanaka@example.org.json and codex-rui.tanaka@example.org-pro.json of rui.tanaka@example.org")
	if line != "files claude 1111111111111111 and codex 2222222222222222 of "+AddressMark {
		t.Errorf("got %s", line)
	}
}

func TestAGoneCredentialKeepsItsLabelForAWhile(t *testing.T) {
	NameCredential("claude-mo.vance@example.com.json", "claude 3333333333333333", "claude-mo.vance@example.com.json", "mo.vance@example.com")
	CredentialGone("claude-mo.vance@example.com.json")
	if got := Redact("removed claude-mo.vance@example.com.json"); got != "removed claude 3333333333333333" {
		t.Errorf("got %s", got)
	}
	// Signed in again: it is no longer gone, so the others going after does not drop it.
	NameCredential("claude-mo.vance@example.com.json", "claude 3333333333333333", "claude-mo.vance@example.com.json", "mo.vance@example.com")
	NameCredential("claude-early@example.com.json", "claude 4444444444444444", "claude-early@example.com.json")
	CredentialGone("claude-early@example.com.json")
	for i := range goneKept {
		key := fmt.Sprintf("claude-later-%d@example.com.json", i)
		NameCredential(key, fmt.Sprintf("claude later %d", i), key)
		CredentialGone(key)
	}
	if got := Redact("removed claude-early@example.com.json"); got != "removed "+AddressMark {
		t.Errorf("the oldest gone falls to the address mark, got %s", got)
	}
	if got := Redact("removed claude-later-0@example.com.json"); got != "removed claude later 0" {
		t.Errorf("got %s", got)
	}
	if got := Redact("kept claude-mo.vance@example.com.json"); got != "kept claude 3333333333333333" {
		t.Errorf("got %s", got)
	}
}

func TestShortNamesAndOtherTextStayAsTheyAre(t *testing.T) {
	NameCredential("claude", "claude 5555555555555555", "claude", "claude-opus", "a.js")
	for _, line := range []string{
		"claude account models: models=claude-opus",
		"a.js beside github.com/sirupsen/logrus@v1.9.3 and user@localhost",
	} {
		if got := Redact(line); got != line {
			t.Errorf("got %s, want %s", got, line)
		}
	}
}
