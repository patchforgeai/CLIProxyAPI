package logging

import (
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

// devyre: a line names its time in UTC with its Z, whatever the computer's zone (round 10 of Anvil's
// convenience audit, A/B's F4: "[2026-12-03 23:55:39]" stood for 06:55 UTC beside UTC times in
// the same line).
func TestDevyreLogLineTimeIsUTCWithItsZ(t *testing.T) {
	entry := log.NewEntry(log.New())
	pacific := time.FixedZone("PST", -8*60*60)
	entry.Time = time.Date(2026, 12, 3, 22, 55, 39, 0, pacific)
	entry.Level = log.InfoLevel
	entry.Message = "next due 2026-12-04T17:49:09Z"

	formatted, err := (&LogFormatter{}).Format(entry)
	if err != nil {
		t.Fatalf("Format() error = %v", err)
	}
	if line := string(formatted); !strings.HasPrefix(line, "[2026-12-04T06:55:39Z] ") {
		t.Fatalf("line %q does not start with its time in UTC", line)
	}
}
