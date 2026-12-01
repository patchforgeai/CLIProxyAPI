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
// why, unless it ended at the provider's own time limit, which would have ended it all the same. Credentials are named by their index (SignInIndex), never by their file's
// name, which holds the address.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	log "github.com/sirupsen/logrus"
)

// RefreshJournalName is the journal's file in the auth folder; not ending in .json, so neither the
// watcher nor a listing takes it for an auth file.
const RefreshJournalName = ".devyre-refreshes"

// journalEntry is one credential's refresh whose answer has not landed: the digest of the refresh
// token it was sent with, and whether its answer is known lost (the router ended before it landed,
// or it was lost on the wire).
type journalEntry struct {
	Token string `json:"token"`
	Lost  bool   `json:"lost,omitempty"`
}

type refreshJournal struct {
	mu      sync.Mutex
	path    string
	entries map[string]journalEntry
}

// SetRefreshJournal keeps the journal in dir (the auth folder), and reads what a router before
// left in it: each entry there is an answer that never landed.
func (m *Manager) SetRefreshJournal(dir string) {
	if m == nil || dir == "" {
		return
	}
	j := &m.devyre.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	j.path = filepath.Join(dir, RefreshJournalName)
	j.entries = make(map[string]journalEntry)
	data, err := os.ReadFile(j.path)
	if err != nil {
		return
	}
	var kept map[string]journalEntry
	if json.Unmarshal(data, &kept) != nil {
		return
	}
	for index, entry := range kept {
		entry.Lost = true
		j.entries[index] = entry
	}
	if len(j.entries) > 0 {
		log.WithFields(log.Fields{"credentials": len(j.entries)}).
			Info("the last router ended before the answers of some refreshes reached their token files")
	}
}

// journalBegin notes a refresh of auth about to be sent, before it is. An entry kept for another
// refresh token than the one it is sent with is stale: that refresh's answer reached the file (the
// router ended between the save and the entry's going), and nothing of it is lost (the attack on
// round 4's fixes, J1).
func (m *Manager) journalBegin(auth *Auth) {
	m.journalChange(auth, func(entries map[string]journalEntry, index string) bool {
		token := tokenDigest(authRefreshToken(auth))
		entry := entries[index]
		if entry.Token != token {
			entry = journalEntry{Token: token}
		}
		entries[index] = entry
		return true
	})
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
			delete(entries, index)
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

// journalLanded notes a save of auth that landed: its entry goes once the file holds another
// refresh token than the one its refresh was sent with (that refresh's answer landed).
func (m *Manager) journalLanded(auth *Auth) {
	m.journalChange(auth, func(entries map[string]journalEntry, index string) bool {
		entry, ok := entries[index]
		if !ok || entry.Token == tokenDigest(authRefreshToken(auth)) {
			return false
		}
		delete(entries, index)
		return true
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
		j.writeLocked()
	}
}

// writeLocked writes the journal whole, synced, then renamed over the old one and its folder
// synced, so a crash leaves the old journal or the new one.
func (j *refreshJournal) writeLocked() {
	data, err := json.Marshal(j.entries)
	if err != nil {
		return
	}
	temp := j.path + ".tmp"
	file, err := os.OpenFile(temp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		log.Warnf("could not write the refresh journal: %v", err)
		return
	}
	_, errWrite := file.Write(data)
	errSync := file.Sync()
	errClose := file.Close()
	if errWrite != nil || errSync != nil || errClose != nil {
		_ = os.Remove(temp)
		log.Warnf("could not write the refresh journal")
		return
	}
	if err := os.Rename(temp, j.path); err != nil {
		_ = os.Remove(temp)
		log.Warnf("could not write the refresh journal: %v", err)
		return
	}
	// A folder's sync is not taken everywhere (Windows): the rename stands either way.
	if dir, err := os.Open(filepath.Dir(j.path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
}
