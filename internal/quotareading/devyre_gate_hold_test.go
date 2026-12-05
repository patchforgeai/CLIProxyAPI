package quotareading

import (
	"testing"
	"time"
)

// claudeWeekHeaders are a reply's unified rate-limit headers with the weekly window at fraction.
func claudeWeekHeaders(fraction string, resetsAt time.Time) map[string]string {
	return map[string]string{
		"anthropic-ratelimit-unified-7d-utilization": fraction,
		"anthropic-ratelimit-unified-7d-reset":       resetsAt.UTC().Format(time.RFC3339),
		"anthropic-ratelimit-unified-5h-utilization": "0.2",
		"anthropic-ratelimit-unified-5h-reset":       resetsAt.Add(-48 * time.Hour).UTC().Format(time.RFC3339),
	}
}

// claudeWeekBody is a usage body with the weekly window at percent.
func claudeWeekBody(percent string, resetsAt time.Time) []byte {
	return []byte(`{"five_hour":{"utilization":20,"resets_at":"` + resetsAt.Add(-48*time.Hour).UTC().Format(time.RFC3339) +
		`"},"seven_day":{"utilization":` + percent + `,"resets_at":"` + resetsAt.UTC().Format(time.RFC3339) + `"}}`)
}

// The flip of 2026-12-05 from the code: a reply's headers read the weekly window as a fraction
// (98.1 % used: 1.9 % left, at the 2 % gate) and the usage body as a whole percent (97: 3 % left),
// and the newest of the two wins each window. Every reading of either flipped the gate, so the
// account went "At limit" and back with each poll and each reply. Held, the gate stands until a
// newer reading clears it by the margin, or the window resets.
func TestQuotaReadingGateFlipsBetweenSourcesUnlessHeld(t *testing.T) {
	const authID = "claude-acc"
	resets := testNow.Add(30 * time.Hour)
	headersAt := testNow
	bodyAt := testNow.Add(10 * time.Minute)
	nextHeadersAt := testNow.Add(10*time.Minute + 30*time.Second)
	nextBodyAt := testNow.Add(20 * time.Minute)

	evaluate := func(store *Store, signals map[string]string, signalsAt, now time.Time, held bool) Evaluation {
		reading := Effective(store, authID, "claude", signals, signalsAt, now)
		if held {
			reading = store.Held(reading, now, defaultGate)
		}
		return Evaluate(reading, "", now, defaultGate)
	}
	body := func(store *Store, percent string, at time.Time) {
		windows, err := FromClaudeUsage(claudeWeekBody(percent, resets), at)
		if err != nil {
			t.Fatalf("FromClaudeUsage: %v", err)
		}
		store.Replace(authID, "claude", windows, at)
	}

	// The cause: no hold, and the gate follows whichever source read last.
	plain := NewStore()
	var flips []bool
	flips = append(flips, evaluate(plain, claudeWeekHeaders("0.981", resets), headersAt, headersAt, false).Usable)
	body(plain, "97", bodyAt)
	flips = append(flips, evaluate(plain, claudeWeekHeaders("0.981", resets), headersAt, bodyAt, false).Usable)
	flips = append(flips, evaluate(plain, claudeWeekHeaders("0.981", resets), nextHeadersAt, nextHeadersAt, false).Usable)
	body(plain, "97", nextBodyAt)
	flips = append(flips, evaluate(plain, claudeWeekHeaders("0.981", resets), nextHeadersAt, nextBodyAt, false).Usable)
	if want := []bool{false, true, false, true}; !equalBools(flips, want) {
		t.Fatalf("without a hold, usable = %v, want the flip %v", flips, want)
	}

	// Held: the gate stands through the coarser source's readings.
	store := NewStore()
	if evaluate(store, claudeWeekHeaders("0.981", resets), headersAt, headersAt, true).Usable {
		t.Fatal("headers at the gate: usable")
	}
	body(store, "97", bodyAt)
	held := evaluate(store, claudeWeekHeaders("0.981", resets), headersAt, bodyAt, true)
	if held.Usable || held.GateReason != "7d exhausted" || !held.GateResetsAt.Equal(resets) {
		t.Fatalf("a body 1 point under the gate let go of it: %+v", held)
	}
	if evaluate(store, claudeWeekHeaders("0.981", resets), nextHeadersAt, nextHeadersAt, true).Usable {
		t.Fatal("headers at the gate again: usable")
	}
	body(store, "95.5", nextBodyAt)
	if evaluate(store, claudeWeekHeaders("0.981", resets), nextHeadersAt, nextBodyAt, true).Usable {
		t.Fatal("4.5 % left, within the margin of the gate: usable")
	}
	// A newer reading that clears the gate by more than the margin lets go of it (a plan restored).
	clearAt := testNow.Add(30 * time.Minute)
	body(store, "60", clearAt)
	if !evaluate(store, claudeWeekHeaders("0.981", resets), nextHeadersAt, clearAt, true).Usable {
		t.Fatal("60 % used: still held")
	}
	// Once let go, a reading near the gate but above it does not gate again.
	body(store, "97", clearAt.Add(time.Minute))
	if !evaluate(store, nil, time.Time{}, clearAt.Add(time.Minute), true).Usable {
		t.Fatal("3 % left after the hold was let go: gated")
	}
}

func TestQuotaReadingGateHoldEndsAtItsReset(t *testing.T) {
	store := NewStore()
	resets := testNow.Add(time.Hour)
	at := func(used float64, observed time.Time) Reading {
		return Reading{AuthID: "a", Windows: []Window{{ID: "7d", Kind: KindLong, UsedPercent: used, ResetsAt: resets, Length: 7 * 24 * time.Hour, ObservedAt: observed, Source: SourceUsage}}}
	}
	if Evaluate(store.Held(at(99, testNow), testNow, defaultGate), "", testNow, defaultGate).Usable {
		t.Fatal("at the gate: usable")
	}
	later := testNow.Add(time.Minute)
	if Evaluate(store.Held(at(97, later), later, defaultGate), "", later, defaultGate).Usable {
		t.Fatal("within the margin: usable")
	}
	// Past its reset the window reads fresh (Effective rolls it forward), and the hold is gone.
	past := resets.Add(time.Second)
	fresh := normalizeWindow(at(97, later).Windows[0], past)
	if !Evaluate(store.Held(Reading{AuthID: "a", Windows: []Window{fresh}}, past, defaultGate), "", past, defaultGate).Usable {
		t.Fatal("after its reset: still held")
	}
	if len(store.holds) != 0 {
		t.Fatalf("holds kept past the reset: %v", store.holds)
	}
}

func TestQuotaReadingGateHoldIsPerWindowAndLetGoByAReset(t *testing.T) {
	store := NewStore()
	resets := testNow.Add(3 * time.Hour)
	week := Window{ID: "7d", Kind: KindLong, UsedPercent: 99, ResetsAt: resets, Length: 7 * 24 * time.Hour, ObservedAt: testNow, Source: SourceHeader}
	short := Window{ID: "5h", Kind: KindShort, UsedPercent: 40, ResetsAt: testNow.Add(time.Hour), Length: 5 * time.Hour, ObservedAt: testNow, Source: SourceHeader}
	store.Held(Reading{AuthID: "a", Windows: []Window{short, week}}, testNow, defaultGate)
	later := testNow.Add(time.Minute)
	week.UsedPercent, week.ObservedAt, short.ObservedAt = 97.5, later, later
	reading := store.Held(Reading{AuthID: "a", Windows: []Window{short, week}}, later, defaultGate)
	if reading.Windows[0].Held || !reading.Windows[1].Held {
		t.Fatalf("held = %v/%v, want the weekly window alone", reading.Windows[0].Held, reading.Windows[1].Held)
	}
	// A reset granted (Store.Reset) lets go of what gated before it.
	store.Reset("a", later)
	again := later.Add(time.Minute)
	week.ObservedAt = again
	if Evaluate(store.Held(Reading{AuthID: "a", Windows: []Window{week}}, again, defaultGate), "", again, defaultGate).Usable == false {
		t.Fatal("held across a reset")
	}
}

func equalBools(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
