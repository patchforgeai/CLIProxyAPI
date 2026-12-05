package quotareading

import "time"

// devyre: a window that gated a credential holds it until a newer reading of that same window
// clears the gate by a margin, or until the window resets (Anvil's convenience audit, round 11,
// F4; devyre/README.md, "A gated window holds until it clears").
//
// Two sources read one window: a reply's headers (a fraction, `utilization` 0.981) and the usage
// body (a percent, 97 or 98), and the newest observation of each window wins (Effective). At the
// gate's edge the two disagree by a point either way, so one account's state flipped with each
// reading of either: on 2026-12-05 one Claude account went "At limit" and back 22 times between
// 03:13 and 05:30 UTC, every ten minutes for 20 to 40 seconds. Within a window's period its use
// only grows (a reset granted or a plan restored drops it far, and Store.Reset clears what was held
// across it), so a reading a point under the gate after one at it is the coarser source, not
// usage given back.

// GateHoldMargin is how much more than the gate a held window's newer reading must leave, in
// percent points, before it stops gating its credential.
const GateHoldMargin = 3.0

// gateHold is a window that gated its credential: when the period it gated in resets, and the
// observation that gated it last.
type gateHold struct {
	resetsAt   time.Time
	observedAt time.Time
}

// Held marks each window of r that still gates (Window.Held) by what gated before at gate
// (Evaluate's gateRemainingPercent), and keeps that for the next: a window at or under the gate
// with a reset ahead holds; one held stays held until a newer observation of it leaves more than
// the gate and GateHoldMargin, or the reset of the period it gated in passes. Pass a reading
// already normalized by Effective (its passed resets rolled forward). A nil store holds nothing.
func (s *Store) Held(r Reading, now time.Time, gate float64) Reading {
	if s == nil || r.AuthID == "" || len(r.Windows) == 0 {
		return r
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	holds := s.holds[r.AuthID]
	windows := make([]Window, len(r.Windows))
	copy(windows, r.Windows)
	for i, window := range windows {
		hold, held := holds[window.ID]
		if held && !hold.resetsAt.After(now) {
			delete(holds, window.ID)
			held = false
		}
		remaining := window.RemainingPercent()
		if remaining <= gate && window.ResetsAt.After(now) {
			if holds == nil {
				holds = make(map[string]gateHold)
				s.holds[r.AuthID] = holds
			}
			if !held || !window.ObservedAt.Before(hold.observedAt) {
				holds[window.ID] = gateHold{resetsAt: window.ResetsAt, observedAt: window.ObservedAt}
			}
			continue
		}
		if !held {
			continue
		}
		// A newer reading clear of the gate by the margin lets go of it; so does one observed when the
		// gating one was that is not at the gate, which is not that reading (a credential whose
		// readings were replaced under the same ID).
		if (window.ObservedAt.After(hold.observedAt) && remaining > gate+GateHoldMargin) ||
			window.ObservedAt.Equal(hold.observedAt) {
			delete(holds, window.ID)
			continue
		}
		windows[i].Held = true
		// Until the reset of the period it gated in: a reading that rolled it forward says nothing
		// of when that one ends.
		if !window.ResetsAt.After(now) || window.ResetsAt.After(hold.resetsAt) {
			windows[i].ResetsAt = hold.resetsAt
		}
	}
	if len(holds) == 0 {
		delete(s.holds, r.AuthID)
	}
	r.Windows = windows
	return r
}
