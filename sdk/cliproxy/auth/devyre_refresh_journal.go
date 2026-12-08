package auth

// devyre: a journal of the refreshes whose answer has not reached the token file (devyre/README.md,
// "No refresh is lost"; round 4 of Anvil's convenience audit, A3). A refresh token is single use:
// a router that ends while a refresh is on the wire, or before its answer's save lands, leaves the
// spent token on disk, and the next refresh after a start meets an invalid grant. That sign-out
// looked random to the person. The journal (`.devyre-refreshes` in the auth folder, written and
// fsynced before each refresh is sent and as its answer lands) says which credentials' last answer
// never landed, across a restart; one whose answer was lost on the wire in this run says the same,
// and both stay known through refreshes that fail in passing until one is answered. A sign-in that
// then ends is listed with the cause (`cause` "answer_lost", noteSignInEndCause), so the app can say
// why, unless it ended at the provider's own time limit, which would have ended it all the same.
// Credentials are named by their index (SignInIndex), never by their file's name, which holds the
// address.
//
// An answer that arrived keeps its tokens there too, before its save is asked for, until a save
// lands (round 8 of the audit, A3's F5): a token file that cannot be written (a locked file, a full
// disk) left the rotated tokens in memory alone, and a crash or a kill meanwhile lost the sign-in.
// The next start puts them back in the credential whose file still holds a refresh token they
// replace, and writes them. They are kept only while the router seals its auth files (authseal:
// the journal is then sealed as they are, with its own name bound in); without a key the journal
// holds digests alone, as before.
//
// A refresh whose entry cannot be written (a full disk) is not sent while its credential's access
// token has time (round 16 of the audit, A3: on a full disk the single-use refresh token was spent
// with the new one in memory alone, and a crash lost the sign-in): the journal is tried again, a
// second doubling to a minute, the listing says why (PendingSaveOf, as for a save that keeps
// failing), and the refresh goes unjournaled only at its last moment, LastTryLead before the access
// token ends, said in the log (journalBeforeSend).

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authseal"
	log "github.com/sirupsen/logrus"
)

// RefreshJournalName is the journal's file in the auth folder; not ending in .json, so neither the
// watcher nor a listing takes it for an auth file.
const RefreshJournalName = ".devyre-refreshes"

// journalEntry is one credential's refresh whose answer has not landed: the digest of the refresh
// token it was sent with (empty once that refresh is settled), when it was first sent with that
// token, and whether its answer is known lost (the router ended before it landed, or it was lost on
// the wire); and the newest answer whose save has not landed, while the auth files are sealed.
type journalEntry struct {
	Token string `json:"token,omitempty"`
	// Sent is when a refresh first went with Token, from which the provider may have spent it: a
	// lost answer's while counts from there after a start (tokenrefresh.LostAnswerTriesBy). Zero in
	// a journal from a router before round 17 of Anvil's convenience audit.
	Sent   time.Time      `json:"sent,omitzero"`
	Lost   bool           `json:"lost,omitempty"`
	Answer *journalAnswer `json:"answer,omitempty"`
}

// journalAnswer is a refresh's answer whose save has not landed: its tokens (the credential's
// metadata that IsAuthTokenPayloadKey names), and the digests of the refresh tokens it replaces,
// its refresh's and those of earlier answers that never landed either, newest first: a token file
// holding one of them is older than the answer.
type journalAnswer struct {
	Tokens   map[string]any `json:"tokens"`
	Replaces []string       `json:"replaces"`
}

// journalAnswerReplacesKept is how many replaced refresh tokens an answer remembers.
const journalAnswerReplacesKept = 4

// empty reports whether the entry holds nothing: no refresh unsettled, no answer unsaved.
func (e journalEntry) empty() bool {
	return e.Token == "" && !e.Lost && e.Answer == nil
}

// put stores entry at index, or removes it when it holds nothing.
func putJournalEntry(entries map[string]journalEntry, index string, entry journalEntry) {
	if entry.empty() {
		delete(entries, index)
		return
	}
	entries[index] = entry
}

type refreshJournal struct {
	mu      sync.Mutex
	path    string
	entries map[string]journalEntry
	// held are the credentials whose refresh waits for the journal to be written, by ID
	// (journalBeforeSend).
	held map[string]*journalHold
}

// journalHold is a credential's refresh held because its journal entry could not be written: since
// when, how many tries, why the last failed (saveFailureReason) and when it is tried again.
type journalHold struct {
	since   time.Time
	tries   int
	reason  string
	lastErr string
	next    time.Time
	// The credential it holds a refresh of: its registration and refresh token (a digest). One
	// replaced since (a new sign-in) or removed has no refresh held any more (journalHeldOf).
	epoch        uint64
	refreshToken string
}

// accessTokenRefusedKey marks a refresh asked for because a request's access token was refused
// (tryRefreshAfterUnauthorized).
type accessTokenRefusedKey struct{}

func withAccessTokenRefused(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, accessTokenRefusedKey{}, true)
}

func accessTokenRefused(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	refused, _ := ctx.Value(accessTokenRefusedKey{}).(bool)
	return refused
}

// journalWriteFile writes the journal (authseal.WriteFile; tests make it fail).
var journalWriteFile = authseal.WriteFile

// ErrRefreshUnjournaled is a refresh not sent because its journal entry could not be written while
// its access token had time (journalBeforeSend). It says nothing of the sign-in: the token is
// unspent.
var ErrRefreshUnjournaled = fmt.Errorf("the refresh journal cannot be written, no refresh is sent while the access token runs: %w", tokenrefresh.ErrNotSent)

// SetRefreshJournal keeps the journal in dir (the auth folder), and reads what a router before
// left in it: each refresh there is an answer that never landed, tried again at once while the
// provider may still take its token (restoreLostAnswers), and each answer kept there whose save
// never landed is put back in its credential and saved (restoreJournaledAnswers). The credentials
// are loaded first (Manager.Load), and the refreshes start after (StartAutoRefresh).
func (m *Manager) SetRefreshJournal(dir string) {
	if m == nil || dir == "" {
		return
	}
	j := &m.devyre.journal
	j.mu.Lock()
	j.path = filepath.Join(dir, RefreshJournalName)
	j.entries = make(map[string]journalEntry)
	var kept map[string]journalEntry
	if data, err := authseal.ReadFile(j.path); err == nil {
		_ = json.Unmarshal(data, &kept)
	}
	lost := make(map[string]journalEntry)
	for index, entry := range kept {
		if entry.Token != "" {
			entry.Lost = true
			lost[index] = entry
		}
		putJournalEntry(j.entries, index, entry)
	}
	if len(lost) > 0 {
		log.WithFields(log.Fields{"credentials": len(lost)}).
			Info("the last router ended before the answers of some refreshes reached their token files")
	}
	answers := make(map[string]journalAnswer)
	for index, entry := range j.entries {
		if entry.Answer != nil {
			answers[index] = *entry.Answer
		}
	}
	j.mu.Unlock()
	m.restoreLostAnswers(lost, time.Now())
	m.restoreJournaledAnswers(answers)
}

// restoreLostAnswers notes each refresh a router before sent and never had the answer of (lost, by
// index) on its credential, where the token file still holds the refresh token it went with: its
// answer was lost when it was sent (the entry's Sent; the start, for a journal that kept none), and
// its token is tried again at the first refresh pass, due or not, within the while the provider may
// still take it (lostAnswerEnds, shouldRefresh), as one lost on the wire is (round 17 of Anvil's
// convenience audit, A3's review: the start marked it lost and nothing more, so its next try came
// when the access token was due, and a 429 to it might put the one after past the while). The
// sign-in is not retrying for it: nothing failed that the start knows of.
func (m *Manager) restoreLostAnswers(lost map[string]journalEntry, now time.Time) {
	if len(lost) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, auth := range m.auths {
		if auth == nil {
			continue
		}
		entry, ok := lost[auth.SignInIndex()]
		if !ok || entry.Token != tokenDigest(authRefreshToken(auth)) || !auth.devyreSignIn.lostAt.IsZero() {
			continue
		}
		// Answered, its answer's save never landed: put back, nothing lost (restoreJournaledAnswers).
		if entry.Answer != nil && slices.Contains(entry.Answer.Replaces, entry.Token) {
			continue
		}
		auth.devyreSignIn.lostAt = entry.Sent
		if entry.Sent.IsZero() || entry.Sent.After(now) {
			auth.devyreSignIn.lostAt = now
		}
		auth.NextRefreshAfter = time.Time{}
		fields := signInLogFields(auth)
		fields["step"] = "restore"
		fields["lost_at"] = auth.devyreSignIn.lostAt.UTC().Format(time.RFC3339)
		log.WithFields(fields).Infof("the refresh of %s that the last router sent at %s lost its answer: tried again now, while the provider may still take its token", signInName(auth), auth.devyreSignIn.lostAt.UTC().Format(time.RFC3339))
	}
}

// restoreJournaledAnswers puts each answer the journal kept back in its credential (by index),
// where the credential's token file still holds a refresh token the answer replaces: the answer
// arrived and its save never landed. The refresh it answered was no lost answer, and the save is
// asked for as a refresh's is, tried again until it lands. An answer whose credential is gone, or
// whose file holds its tokens or another sign-in's, is dropped.
func (m *Manager) restoreJournaledAnswers(answers map[string]journalAnswer) {
	if len(answers) == 0 {
		return
	}
	byIndex := make(map[string]*Auth)
	m.mu.RLock()
	for _, auth := range m.auths {
		if auth != nil {
			byIndex[auth.SignInIndex()] = auth.Clone()
		}
	}
	m.mu.RUnlock()
	for index, answer := range answers {
		auth := byIndex[index]
		held := ""
		if auth != nil {
			held = tokenDigest(authRefreshToken(auth))
		}
		answered := tokenDigest(stringOf(answer.Tokens["refresh_token"]))
		if auth == nil || held == "" || held == answered || !slices.Contains(answer.Replaces, held) {
			m.journalChangeIndex(index, func(entry journalEntry) journalEntry {
				entry.Answer = nil
				return entry
			})
			continue
		}
		// Its own refresh was answered: no answer of it is lost. One sent later with the answer's
		// refresh token stays as it is (its token may be spent).
		m.journalChangeIndex(index, func(entry journalEntry) journalEntry {
			if slices.Contains(answer.Replaces, entry.Token) {
				entry.Token, entry.Lost = "", false
			}
			return entry
		})
		updated := auth.Clone()
		applyTokenPayload(updated, answer.Tokens)
		// The file holds a refresh token the answer replaced: the watcher reading it back keeps
		// the answer's (keepUnspentTokens).
		m.noteSpentRefreshToken(auth.ID, authRefreshToken(auth))
		fields := signInLogFields(auth)
		fields["step"] = "restore"
		if _, err := m.UpdateRefreshedAuth(context.Background(), auth, updated); err != nil {
			log.WithFields(fields).Warnf("could not put back the tokens of %s that the last router refreshed and never saved: %v", signInName(auth), err)
			continue
		}
		log.WithFields(fields).Infof("put back the tokens of %s that the last router refreshed and never saved", signInName(auth))
	}
}

// applyTokenPayload makes tokens auth's token payload (IsAuthTokenPayloadKey): its own payload's
// keys that tokens lacks go, as a refresh's answer replaces them.
func applyTokenPayload(auth *Auth, tokens map[string]any) {
	if auth.Metadata == nil {
		auth.Metadata = make(map[string]any)
	}
	for key := range auth.Metadata {
		if _, kept := tokens[key]; !kept && IsAuthTokenPayloadKey(key) {
			delete(auth.Metadata, key)
		}
	}
	for key, value := range tokens {
		if IsAuthTokenPayloadKey(key) {
			auth.Metadata[key] = value
		}
	}
}

// tokenPayload is auth's token payload (IsAuthTokenPayloadKey), copied.
func tokenPayload(auth *Auth) map[string]any {
	tokens := make(map[string]any)
	for key, value := range auth.Metadata {
		if IsAuthTokenPayloadKey(key) {
			tokens[key] = value
		}
	}
	return tokens
}

func stringOf(value any) string {
	text, _ := value.(string)
	return text
}

// journalAnswered keeps a refresh's answer (updated) until its save lands, before the save is
// asked for: what the next start puts back if it never does. Only while the auth files are sealed,
// and only an answer that replaced the refresh token (one that kept it loses nothing unsaved).
func (m *Manager) journalAnswered(base, updated *Auth) {
	spent, answered := authRefreshToken(base), authRefreshToken(updated)
	if !authseal.Enabled() || spent == "" || answered == "" || spent == answered {
		return
	}
	m.journalChange(base, func(entries map[string]journalEntry, index string) bool {
		entry := entries[index]
		replaces := []string{tokenDigest(spent)}
		if entry.Answer != nil {
			for _, each := range entry.Answer.Replaces {
				if !slices.Contains(replaces, each) && len(replaces) < journalAnswerReplacesKept {
					replaces = append(replaces, each)
				}
			}
		}
		entry.Answer = &journalAnswer{Tokens: tokenPayload(updated), Replaces: replaces}
		entries[index] = entry
		return true
	})
}

// journalBegin notes a refresh of auth about to be sent, before it is, and returns the error of a
// journal that could not be written, the entry as it was (the refresh is not sent:
// journalBeforeSend). An entry kept for another refresh token than the one it is sent with is
// stale: that refresh's answer reached the file (the router ended between the save and the
// entry's going), and nothing of it is lost (the attack on round 4's fixes, J1).
func (m *Manager) journalBegin(auth *Auth) error {
	if m == nil || auth == nil {
		return nil
	}
	j := &m.devyre.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.path == "" || j.entries == nil {
		return nil
	}
	index := auth.SignInIndex()
	previous, had := j.entries[index]
	entry := previous
	if token := tokenDigest(authRefreshToken(auth)); entry.Token != token || entry.Sent.IsZero() {
		// An unsaved answer stays: the file is older.
		entry.Token, entry.Lost, entry.Sent = token, entry.Lost && entry.Token == token, time.Now()
	}
	j.entries[index] = entry
	if err := j.writeLocked(); err != nil {
		if had {
			j.entries[index] = previous
		} else {
			delete(j.entries, index)
		}
		return err
	}
	return nil
}

// journalBeforeSend journals a refresh of auth about to be sent (journalBegin) and reports whether
// it is held, with the error the refresh returns. One whose entry cannot be written is not sent
// while the access token has time: the credential is tried again a second on, doubling to a minute,
// never past its last moment (refreshEnds.lastHeld: LastTryLead before the access token ends, or
// before the while for a lost answer's token ends where that comes first, as a 429's hold lets it
// through then), and listed with why the journal cannot be written (PendingSaveOf: "Can't save its
// sign-in: the disk is full" in a supervising app). At its last moment, with no access token that
// runs (none known, or one run out), or with one a request just had refused (`refused`: the
// provider no longer takes it, so the account would fail every request until the disk has room; a
// read's renewal keeps holding), it goes unjournaled, said in the log: a crash before its answer is
// saved loses the sign-in, where holding it on would leave the account out.
func (m *Manager) journalBeforeSend(auth *Auth, now time.Time, refused bool) (bool, error) {
	errJournal := m.journalBegin(auth)
	if errJournal == nil {
		m.endJournalHold(auth, "", nil)
		return false, nil
	}
	last, what, ok := refreshEndsOf(auth).lastHeld(now)
	switch {
	case refused:
		m.endJournalHold(auth, "a request had its access token refused", errJournal)
		return false, nil
	case !ok:
		m.endJournalHold(auth, "its access token has no time left to wait for the journal", errJournal)
		return false, nil
	case !last.After(now):
		m.endJournalHold(auth, what+", no time left to wait for the journal", errJournal)
		return false, nil
	}
	hold := m.noteJournalHold(auth, errJournal, now)
	next := hold.next
	if next.After(last) {
		next = last
	}
	m.mu.Lock()
	if current := m.auths[auth.ID]; current != nil && current.RegistrationEpoch == auth.RegistrationEpoch {
		current.NextRefreshAfter = next
		current.Generation++
		current.UpdatedAt = now
		if m.scheduler != nil {
			m.scheduler.upsertAuth(current.Clone())
		}
	}
	m.mu.Unlock()
	m.queueRefreshReschedule(auth.ID)
	if hold.tries <= 3 || hold.tries%10 == 0 {
		fields := signInLogFields(auth)
		fields["step"] = "journal"
		fields["tries"] = hold.tries
		fields["reason"] = hold.reason
		log.WithFields(fields).Warnf("the refresh of %s is not sent: its journal entry could not be written (%v); tried again at %s, sent unjournaled at %s at the latest, before %s", signInName(auth), errJournal, next.UTC().Format(time.RFC3339), last.UTC().Format(time.RFC3339), what)
	}
	return true, fmt.Errorf("%w: %w", ErrRefreshUnjournaled, errJournal)
}

// noteJournalHold notes auth's refresh held for err, the journal's write error, at now.
func (m *Manager) noteJournalHold(auth *Auth, err error, now time.Time) journalHold {
	j := &m.devyre.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.held == nil {
		j.held = make(map[string]*journalHold)
	}
	hold := j.held[auth.ID]
	if hold == nil {
		hold = &journalHold{since: now}
		j.held[auth.ID] = hold
	}
	hold.epoch, hold.refreshToken = auth.RegistrationEpoch, tokenDigest(authRefreshToken(auth))
	hold.tries++
	hold.reason = saveFailureReason(err)
	hold.lastErr = err.Error()
	hold.next = now.Add(min(saveRetryBase<<min(hold.tries-1, 6), saveRetryMax))
	return *hold
}

// endJournalHold notes auth's refresh sent: journaled (why empty), or unjournaled for why, its
// journal's write having failed with errJournal.
func (m *Manager) endJournalHold(auth *Auth, why string, errJournal error) {
	hold := m.dropJournalHold(auth.ID)
	fields := signInLogFields(auth)
	fields["step"] = "journal"
	switch {
	case why != "":
		log.WithFields(fields).Warnf("the refresh of %s is sent unjournaled: %s (%v); a crash before its answer is saved loses the sign-in", signInName(auth), why, errJournal)
	case hold != nil:
		fields["tries"] = hold.tries + 1
		log.WithFields(fields).Infof("the refresh of %s is journaled and sent, after %d tries over %s", signInName(auth), hold.tries, time.Since(hold.since).Round(time.Second))
	}
}

// journalSavedBeside notes a save of id's token file that landed while its refresh is held for
// the journal: the hold ends only if the journal writes now (the disk had room for the token file,
// and has for the journal too). One whose journal still fails on its own (its file denied or
// locked) stays, its since kept: a save that lands every few seconds would otherwise start it again
// each time, and a supervising app, which says it after a minute, would never say it.
func (m *Manager) journalSavedBeside(id string) {
	j := &m.devyre.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	hold := j.held[id]
	if hold == nil || j.path == "" || j.entries == nil {
		return
	}
	if err := j.writeLocked(); err != nil {
		hold.reason, hold.lastErr = saveFailureReason(err), err.Error()
		return
	}
	delete(j.held, id)
}

// dropJournalHold forgets the refresh of id held for its journal, if one is, and returns it: sent
// (endJournalHold).
func (m *Manager) dropJournalHold(id string) *journalHold {
	j := &m.devyre.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	hold := j.held[id]
	delete(j.held, id)
	return hold
}

// journalHeldOf is auth's refresh held for its journal, while it is (PendingSaveOf): never one of
// a credential removed since, or replaced by a new sign-in (another registration or refresh token).
func (m *Manager) journalHeldOf(id string) (PendingSave, bool) {
	m.mu.RLock()
	current := m.auths[id]
	var epoch uint64
	var refreshToken string
	if current != nil {
		epoch, refreshToken = current.RegistrationEpoch, tokenDigest(authRefreshToken(current))
	}
	m.mu.RUnlock()
	j := &m.devyre.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	hold := j.held[id]
	if hold == nil {
		return PendingSave{}, false
	}
	if current == nil || hold.epoch != epoch || hold.refreshToken != refreshToken {
		delete(j.held, id)
		return PendingSave{}, false
	}
	return PendingSave{Since: hold.since, Tries: hold.tries, Reason: hold.reason}, true
}

// journalFailed notes a refresh of auth that failed in passing, or was never sent: an answer lost
// on the wire (`lost`) is known from then on; an entry that already knew one keeps it, as the
// spent token is still the file's (a start whose first refresh did not get out, J2); any other
// goes, as nothing was spent.
func (m *Manager) journalFailed(auth *Auth, lost bool) {
	m.journalChange(auth, func(entries map[string]journalEntry, index string) bool {
		entry, ok := entries[index]
		switch {
		case lost:
			entry.Lost = true
			entries[index] = entry
			return true
		case ok && entry.Lost:
			return false
		default:
			entry.Token = ""
			putJournalEntry(entries, index, entry)
			return ok
		}
	})
}

// journalSettled notes a refresh of auth that was answered and saved: nothing of it is lost.
func (m *Manager) journalSettled(auth *Auth) {
	m.journalChange(auth, func(entries map[string]journalEntry, index string) bool {
		_, ok := entries[index]
		delete(entries, index)
		return ok
	})
}

// journalLanded notes a save of auth that landed: its refresh is settled once the file holds
// another refresh token than the one it was sent with (that refresh's answer landed), and its
// unsaved answer goes once the file holds none it replaces (it holds the answer's tokens, or newer).
func (m *Manager) journalLanded(auth *Auth) {
	m.journalChange(auth, func(entries map[string]journalEntry, index string) bool {
		entry, ok := entries[index]
		if !ok {
			return false
		}
		landed := tokenDigest(authRefreshToken(auth))
		changed := false
		if entry.Token != "" && entry.Token != landed {
			entry.Token, entry.Lost, changed = "", false, true
		}
		if entry.Answer != nil && !slices.Contains(entry.Answer.Replaces, landed) {
			entry.Answer, changed = nil, true
		}
		if changed {
			putJournalEntry(entries, index, entry)
		}
		return changed
	})
}

// journalLost reports whether the answer to a refresh with auth's refresh token is known never to
// have landed, and forgets it: what a sign-in that ends now is told by.
func (m *Manager) journalLost(auth *Auth) bool {
	lost := false
	m.journalChange(auth, func(entries map[string]journalEntry, index string) bool {
		entry, ok := entries[index]
		if !ok {
			return false
		}
		lost = entry.Lost && entry.Token == tokenDigest(authRefreshToken(auth))
		delete(entries, index)
		return true
	})
	return lost
}

// journalChange changes auth's entry under the journal's lock and writes the journal when change
// says it changed. Without a journal (no auth folder: tests, a store that keeps none), nothing.
func (m *Manager) journalChange(auth *Auth, change func(entries map[string]journalEntry, index string) bool) {
	if m == nil || auth == nil {
		return
	}
	j := &m.devyre.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.path == "" || j.entries == nil {
		return
	}
	if change(j.entries, auth.SignInIndex()) {
		j.writeOrWarnLocked()
	}
}

// journalChangeIndex changes the entry at index, when there is one, and writes the journal.
func (m *Manager) journalChangeIndex(index string, change func(entry journalEntry) journalEntry) {
	j := &m.devyre.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	entry, ok := j.entries[index]
	if j.path == "" || !ok {
		return
	}
	putJournalEntry(j.entries, index, change(entry))
	j.writeOrWarnLocked()
}

// writeLocked writes the journal whole, sealed while the auth files are (authseal.WriteFile: a
// temporary file synced, renamed over the old one, its folder synced), so a crash leaves the old
// journal or the new one.
func (j *refreshJournal) writeLocked() error {
	data, err := json.Marshal(j.entries)
	if err != nil {
		return err
	}
	return journalWriteFile(j.path, data)
}

// writeOrWarnLocked writes the journal (writeLocked), and says in the log when it could not.
func (j *refreshJournal) writeOrWarnLocked() {
	if err := j.writeLocked(); err != nil {
		log.Warnf("could not write the refresh journal: %v", err)
	}
}
