package auth

// devyre: no refresh is lost (devyre/README.md, "No refresh is lost").
//
// A save that fails is tried again until one lands, and once more at shutdown (Flush): before,
// a failed save of rotated tokens was a warning, and the file kept the spent refresh token until
// the next write, four hours later at best; a restart meanwhile loaded the dead token.
//
// The persist guard keeps an older state from overwriting a newer one. Upstream moved its
// watermark for every save asked for, the watcher's skipped ones and the failed ones included:
// a refresh's save that came after a watcher update was dropped without a word. Now the watermark
// is the last write that landed, and a skipped save (the watcher read the file) only says which
// refresh token the newest state holds: an older save that would put back another one is
// dropped, so a refresh never writes its tokens over a new sign-in's.
//
// And the watcher reading back a file that holds a refresh token this router has spent (one
// whose save had not landed yet) no longer puts the dead token back in memory: the credential
// keeps its newer tokens, and they are written again.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
)

// spentKept is how many of a credential's spent refresh tokens are remembered.
const spentKept = 4

// The wait before a failed save is tried again: a second, doubling to a minute (tests shorten it).
var (
	saveRetryBase = time.Second
	saveRetryMax  = time.Minute
)

// persistedState is a credential's state as a save saw it.
type persistedState struct {
	epoch, generation uint64
	refreshToken      string
}

func persistedStateOf(auth *Auth) persistedState {
	return persistedState{epoch: auth.RegistrationEpoch, generation: auth.Generation, refreshToken: tokenDigest(authRefreshToken(auth))}
}

func (s persistedState) before(other persistedState) bool {
	return s.epoch < other.epoch || (s.epoch == other.epoch && s.generation < other.generation)
}

// admits reports whether a save of auth may go to the store (skip: the watcher's, which only
// records what it saw).
func (l *authPersistLock) admits(auth *Auth, skip bool) bool {
	state := persistedStateOf(auth)
	if skip {
		if !state.before(l.known) {
			l.known = state
		}
		return false
	}
	wrote := persistedState{epoch: l.lastEpoch, generation: l.lastGeneration}
	if l.wrote && !wrote.before(state) {
		return false // the store holds this state or a newer one
	}
	if state.before(l.known) && state.refreshToken != l.known.refreshToken {
		return false // it would put back tokens the newest state no longer holds
	}
	return true
}

func (l *authPersistLock) landed(auth *Auth) {
	state := persistedStateOf(auth)
	l.wrote, l.lastEpoch, l.lastGeneration = true, state.epoch, state.generation
	if !state.before(l.known) {
		l.known = state
	}
}

func tokenDigest(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// devyreSaveRetries are the credentials whose last save failed.
type devyreSaveRetries struct {
	mu      sync.Mutex
	pending map[string]*pendingSave
	timer   *time.Timer
	stopped bool
}

type pendingSave struct {
	failures int
	since    time.Time
	next     time.Time
	lastErr  string
	reason   string
}

// Why a save keeps failing, as the listing says it (PendingSave.Reason).
const (
	// SaveDiskFull: the disk holds no room for the file.
	SaveDiskFull = "disk_full"
	// SaveDenied: the file or its folder may not be written.
	SaveDenied = "denied"
	// SaveLocked: another program holds the file (Windows).
	SaveLocked = "locked"
	// SaveFailed: anything else.
	SaveFailed = "failed"
)

// saveFailureReason sorts a failed save by what it means for the person: a full disk, a file that
// may not be written, a file another program holds, or anything else.
func saveFailureReason(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, syscall.ENOSPC) {
		return SaveDiskFull
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "no space left") || strings.Contains(text, "not enough space") ||
		strings.Contains(text, "disk is full") || strings.Contains(text, "disk quota exceeded"):
		return SaveDiskFull
	case errors.Is(err, os.ErrPermission) || strings.Contains(text, "permission denied") ||
		strings.Contains(text, "access is denied") || strings.Contains(text, "read-only file system"):
		return SaveDenied
	case strings.Contains(text, "being used by another process") || strings.Contains(text, "lock violation"):
		return SaveLocked
	default:
		return SaveFailed
	}
}

// PendingSave is a save of a credential's tokens that has failed and not landed since: since when,
// how many tries, and why the last failed (SaveDiskFull, SaveDenied, SaveLocked, SaveFailed).
type PendingSave struct {
	Since  time.Time
	Tries  int
	Reason string
}

// PendingSaveOf is the save of id that keeps failing, while it does (devyre/README.md, "No refresh
// is lost"): the v8 listing's `sign_in.save_pending`, which a supervising app shows on the account
// (round 9 of Anvil's convenience audit, A3's F6: it was said in the log alone). A refresh held
// because its journal entry cannot be written is one too (round 16, A3: journalBeforeSend): its
// sign-in cannot be saved safely either.
func (m *Manager) PendingSaveOf(id string) (PendingSave, bool) {
	if m == nil {
		return PendingSave{}, false
	}
	r := &m.devyre.saves
	r.mu.Lock()
	pending := r.pending[id]
	var save PendingSave
	if pending != nil {
		save = PendingSave{Since: pending.since, Tries: pending.failures, Reason: pending.reason}
	}
	r.mu.Unlock()
	if pending == nil {
		return m.journalHeldOf(id)
	}
	return save, true
}

// devyreNoteSave records how a save of auth went: a failure is tried again until one lands.
func (m *Manager) devyreNoteSave(auth *Auth, err error) {
	if m == nil || auth == nil {
		return
	}
	r := &m.devyre.saves
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		m.journalLanded(auth) // devyre: a refresh's tokens on disk (devyre_refresh_journal.go)
		// A refresh held for its journal is said no more once the journal writes again, which a
		// token file's save does not show: the journal may fail on its own (journalSavedBeside).
		m.journalSavedBeside(auth.ID)
		if pending := r.pending[auth.ID]; pending != nil {
			delete(r.pending, auth.ID)
			fields := signInLogFields(auth)
			fields["step"] = "save"
			fields["tries"] = pending.failures + 1
			log.WithFields(fields).
				Infof("saved %s after %d failed tries over %s", signInName(auth), pending.failures, time.Since(pending.since).Round(time.Second))
		}
		return
	}
	if r.pending == nil {
		r.pending = make(map[string]*pendingSave)
	}
	now := time.Now()
	pending := r.pending[auth.ID]
	if pending == nil {
		pending = &pendingSave{since: now}
		r.pending[auth.ID] = pending
	}
	pending.failures++
	pending.lastErr = err.Error()
	pending.reason = saveFailureReason(err)
	wait := saveRetryBase << min(pending.failures-1, 6)
	pending.next = now.Add(min(wait, saveRetryMax))
	if pending.failures <= 3 || pending.failures%10 == 0 {
		fields := signInLogFields(auth)
		fields["step"] = "save"
		fields["tries"] = pending.failures
		log.WithFields(fields).
			Warnf("could not save %s (try %d): %v; trying again at %s", signInName(auth), pending.failures, err, pending.next.Format(time.RFC3339))
	}
	if !r.stopped { // stopping: the next flush tries it
		m.armSaveRetryLocked(r)
	}
}

func (m *Manager) armSaveRetryLocked(r *devyreSaveRetries) {
	var soonest time.Time
	for _, pending := range r.pending {
		if soonest.IsZero() || pending.next.Before(soonest) {
			soonest = pending.next
		}
	}
	if soonest.IsZero() {
		return
	}
	wait := max(time.Until(soonest), 0)
	if r.timer == nil {
		r.timer = time.AfterFunc(wait, func() { m.retrySaves(false) })
		return
	}
	r.timer.Reset(wait)
}

// retrySaves saves again each credential whose last save failed (all of them with now, else
// those due), as the manager holds it now.
func (m *Manager) retrySaves(now bool) {
	r := &m.devyre.saves
	r.mu.Lock()
	due := make([]string, 0, len(r.pending))
	at := time.Now()
	for id, pending := range r.pending {
		if now || !pending.next.After(at) {
			due = append(due, id)
		}
	}
	r.mu.Unlock()
	for _, id := range due {
		m.mu.RLock()
		auth := m.auths[id].Clone()
		m.mu.RUnlock()
		if auth == nil {
			r.mu.Lock()
			delete(r.pending, id)
			r.mu.Unlock()
			continue
		}
		_ = m.persist(context.Background(), auth)
	}
	r.mu.Lock()
	if !r.stopped {
		m.armSaveRetryLocked(r)
	}
	r.mu.Unlock()
}

// savePending reports whether a save of id has failed and not landed since.
func (m *Manager) savePending(id string) bool {
	r := &m.devyre.saves
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pending[id] != nil
}

// FlushPendingSaves tries once more, now, every save that has not landed, and stops trying
// after; it returns the credentials still unsaved. For a shutdown.
func (m *Manager) FlushPendingSaves() []string {
	if m == nil {
		return nil
	}
	m.retrySaves(true)
	r := &m.devyre.saves
	r.mu.Lock()
	defer r.mu.Unlock()
	// What fails from here on is tried once more by the next flush, not on a timer.
	r.stopped = true
	if r.timer != nil {
		r.timer.Stop()
	}
	unsaved := make([]string, 0, len(r.pending))
	for id, pending := range r.pending {
		unsaved = append(unsaved, id)
		fields, name := m.signInFieldsOf(id)
		fields["step"] = "save"
		fields["tries"] = pending.failures
		log.WithFields(fields).Warnf("%s is not saved at shutdown: %s", name, pending.lastErr)
	}
	return unsaved
}

// noteSpentRefreshToken remembers that a refresh of id spent token.
func (m *Manager) noteSpentRefreshToken(id, token string) {
	if m == nil || id == "" || token == "" {
		return
	}
	digest := tokenDigest(token)
	value, _ := m.devyre.spent.LoadOrStore(id, &spentTokens{})
	spent := value.(*spentTokens)
	spent.mu.Lock()
	defer spent.mu.Unlock()
	spent.digests = append(spent.digests, digest)
	if len(spent.digests) > spentKept {
		spent.digests = spent.digests[len(spent.digests)-spentKept:]
	}
}

func (m *Manager) spentRefreshToken(id, token string) bool {
	if m == nil || token == "" {
		return false
	}
	value, ok := m.devyre.spent.Load(id)
	if !ok {
		return false
	}
	spent := value.(*spentTokens)
	digest := tokenDigest(token)
	spent.mu.Lock()
	defer spent.mu.Unlock()
	for _, each := range spent.digests {
		if each == digest {
			return true
		}
	}
	return false
}

type spentTokens struct {
	mu      sync.Mutex
	digests []string
}

// keepUnspentTokens, for a replacement the watcher read from the file (skip), puts existing's
// tokens back when the file holds a refresh token this router has spent: the file is older than
// the credential (its save had not landed yet). It reports whether it did, for the caller to
// write the credential again.
func (m *Manager) keepUnspentTokens(existing, replacement *Auth) bool {
	if existing == nil || replacement == nil || !m.spentRefreshToken(existing.ID, authRefreshToken(replacement)) ||
		authRefreshToken(existing) == authRefreshToken(replacement) {
		return false
	}
	if replacement.Metadata == nil {
		replacement.Metadata = make(map[string]any)
	}
	for key := range replacement.Metadata {
		if _, kept := existing.Metadata[key]; !kept && IsAuthTokenPayloadKey(key) {
			delete(replacement.Metadata, key)
		}
	}
	for key, value := range existing.Metadata {
		if IsAuthTokenPayloadKey(key) {
			replacement.Metadata[key] = value
		}
	}
	fields := signInLogFields(existing)
	fields["step"] = "save"
	log.WithFields(fields).
		Warnf("the token file of %s holds a refresh token already spent: its newer tokens are kept and written again", signInName(existing))
	return true
}

// withPersist undoes WithSkipPersist.
func withPersist(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, skipPersistContextKey{}, false)
}
