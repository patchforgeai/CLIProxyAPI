package management

import (
	"testing"
	"time"
)

// devyre: the log's lines name their time in UTC with its Z now (logging.LogTimeLayout), and a
// rotated file keeps lines in local time with no zone from before: both are read for `after`.
func TestDevyreLogLinesTimesInUTCAndInLocalTimeAreBothRead(t *testing.T) {
	utc := time.Date(2026, 12, 4, 6, 55, 39, 0, time.UTC)
	if got := parseTimestamp("[2026-12-04T06:55:39Z] [--------] [info ] read"); got != utc.Unix() {
		t.Fatalf("a UTC line read as %d, want %d", got, utc.Unix())
	}
	local := time.Date(2026, 12, 3, 22, 55, 39, 0, time.Local)
	if got := parseTimestamp("[2026-12-03 22:55:39] [--------] [info ] read"); got != local.Unix() {
		t.Fatalf("a local line read as %d, want %d", got, local.Unix())
	}
	if got := parseTimestamp("[2026-12-04T06:55:39X] nothing"); got != 0 {
		t.Fatalf("a malformed line read as %d", got)
	}
}
