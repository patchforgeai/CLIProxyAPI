package auth

// devyre: a shutdown waits for the refreshes in flight (devyre/README.md, "No refresh is lost").
// A refresh's request outlives its caller (internal/auth/tokenrefresh), but the process did not:
// Shutdown only cancelled the refresh loop and returned in microseconds while a refresh was on
// the wire (REPORT 3a, the probe), and the process exited before its answer was saved, which
// leaves the spent refresh token on disk. Now Shutdown waits for them, a bounded while that the
// supervisor's stop grace allows (Anvil's supervisor.ts, `stopGraceMs`).
//
// Before a planned stop (an update's restart, a quit: the lifeline's "shutdown planned" line) the
// router starts no new refresh and waits for those in flight up to their own limit
// (PlannedRefreshDrainWait), outliving its supervisor if it must: a refresh cut on the wire spends
// its single-use refresh token for an answer nobody saves (round 15 of Anvil's convenience audit,
// A/B's F6, where a restart for an update gave it the 2 s an unplanned stop gets).

import (
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	log "github.com/sirupsen/logrus"
)

// RefreshDrainWait is how long a shutdown waits for the refreshes in flight: a refresh's exchange
// takes about a second (its own bound, 30 s, is longer than a stop may take), and Anvil's
// supervisor gives the router 3 s to stop before it kills it (supervisor.ts `stopGraceMs`), within
// the server's own 5 s stop budget.
const RefreshDrainWait = 2 * time.Second

// PlannedRefreshDrainWait is how long a planned stop waits for the refreshes in flight: a refresh's
// own bound (tokenrefresh's 30 s, its replays and waits included) and a second for the save of
// what it got.
const PlannedRefreshDrainWait = 31 * time.Second

// ErrStopping is a refresh refused because a planned stop has begun (PlanStop): its refresh token
// stays unspent for the router after this one. It was never sent (tokenrefresh.ErrNotSent), which
// every caller reads as a refresh that said nothing of the sign-in.
var ErrStopping = fmt.Errorf("the router is stopping, no refresh starts: %w", tokenrefresh.ErrNotSent)

// devyrePlannedStop is set once the supervisor said the stop to come is planned (PlanStop): one
// service runs in a process, and the lifeline is the process's.
var devyrePlannedStop atomic.Bool

// PlanStop says the stop to come is planned: from now on no refresh starts (ErrStopping), and the
// shutdown waits PlannedRefreshDrainWait for those in flight (DrainWait).
func PlanStop() {
	if !devyrePlannedStop.Swap(true) {
		log.Info("a planned stop: no refresh starts from now on, and those in flight are waited for")
	}
}

// StopIsPlanned reports whether PlanStop was called.
func StopIsPlanned() bool { return devyrePlannedStop.Load() }

// DrainWait is how long the shutdown waits for the refreshes in flight: PlannedRefreshDrainWait
// before a planned stop, RefreshDrainWait before any other (the supervisor's restart of a router
// that stalled, its stdin's end: its supervisor may be gone, and kills it after 3 s).
func DrainWait() time.Duration {
	if StopIsPlanned() {
		return PlannedRefreshDrainWait
	}
	return RefreshDrainWait
}

// devyreRefreshDrain counts the refreshes in flight, by credential.
type devyreRefreshDrain struct {
	mu       sync.Mutex
	inFlight map[string]int
	idle     chan struct{}
}

// begin counts a refresh of id in flight; false, counting nothing, once a planned stop has begun.
func (d *devyreRefreshDrain) begin(id string) bool {
	if StopIsPlanned() {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.inFlight == nil {
		d.inFlight = make(map[string]int)
	}
	if len(d.inFlight) == 0 {
		d.idle = make(chan struct{})
	}
	d.inFlight[id]++
	return true
}

func (d *devyreRefreshDrain) end(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.inFlight[id] <= 1 {
		delete(d.inFlight, id)
	} else {
		d.inFlight[id]--
	}
	if len(d.inFlight) == 0 && d.idle != nil {
		close(d.idle)
		d.idle = nil
	}
}

// RefreshesInFlight is how many credentials have a refresh in flight now. Once a planned stop has
// begun (PlanStop) none starts, so it only goes down: what the shutdown reads of it before its
// drain says whether there is anything to wait for (devyre_settle.go).
func (m *Manager) RefreshesInFlight() int {
	if m == nil {
		return 0
	}
	d := &m.devyre.refreshes
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.inFlight)
}

// DrainRefreshes waits up to wait for the refreshes in flight to land, and returns the
// credentials of those still in flight after it, which a shutdown then abandons.
func (m *Manager) DrainRefreshes(wait time.Duration) []string {
	if m == nil {
		return nil
	}
	d := &m.devyre.refreshes
	d.mu.Lock()
	idle := d.idle
	waiting := len(d.inFlight)
	d.mu.Unlock()
	if idle == nil {
		return nil
	}
	started := time.Now()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-idle:
		log.WithFields(log.Fields{"refreshes": waiting, "waited": time.Since(started).Round(time.Millisecond).String()}).
			Infof("shutdown waited for %d refresh(es) in flight", waiting)
		return nil
	case <-timer.C:
	}
	d.mu.Lock()
	left := make([]string, 0, len(d.inFlight))
	for id := range d.inFlight {
		left = append(left, id)
	}
	d.mu.Unlock()
	sort.Strings(left)
	for _, id := range left {
		fields, name := m.signInFieldsOf(id)
		fields["step"] = "shutdown"
		log.WithFields(fields).
			Warnf("the refresh of %s is still in flight after %s at shutdown and is abandoned: if its request reached the provider, the refresh token it sent is spent and its answer lost", name, wait)
	}
	return left
}
