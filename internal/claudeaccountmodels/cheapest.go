package claudeaccountmodels

// devyre: the models a count of a message's tokens is asked on (runtime/executor
// devyre_token_count.go), cheapest first. Round 9 of Anvil's convenience audit, F5: the carry's
// check and the proof of a revocation asked on a fixed claude-haiku-4-5, the oldest model the
// accounts listed, so once Anthropic retired it every check would have read as unchecked and every
// removal as a token left.

import (
	"sort"
	"strings"
	"time"
)

// familyCost ranks a model's family by its price: Haiku below Sonnet below Opus, and a family this
// does not know after them (its price unknown).
func familyCost(id string) int {
	id = strings.ToLower(id)
	switch {
	case strings.Contains(id, "haiku"):
		return 0
	case strings.Contains(id, "sonnet"):
		return 1
	case strings.Contains(id, "opus"):
		return 2
	default:
		return 3
	}
}

// CheapestFirst is the ids of entries ordered cheapest first: by family (familyCost), and within a
// family the newest first (its created_at; one without, after those with), as the model least
// likely to be retired soon; the listed order breaks ties. A count spends none of the plan's usage
// on any of them, so the price only orders the families.
func CheapestFirst(entries []Entry) []string {
	type ranked struct {
		id      string
		cost    int
		created time.Time
		at      int
	}
	seen := make(map[string]struct{}, len(entries))
	list := make([]ranked, 0, len(entries))
	for index, entry := range entries {
		id := strings.TrimSpace(entry.ID)
		key := strings.ToLower(id)
		if id == "" {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		created, _ := time.Parse(time.RFC3339, strings.TrimSpace(entry.CreatedAt))
		list = append(list, ranked{id: id, cost: familyCost(id), created: created, at: index})
	}
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.cost != b.cost {
			return a.cost < b.cost
		}
		if !a.created.Equal(b.created) {
			// The newest first; one with no time after one with a time.
			return a.created.After(b.created)
		}
		return a.at < b.at
	})
	out := make([]string, 0, len(list))
	for _, each := range list {
		out = append(out, each.id)
	}
	return out
}

// Everything is every entry of every list kept, each id once, in no order that means anything:
// what Anthropic serves the router's Claude accounts now, where one account's own list is unknown.
func (s *Store) Everything() []Entry {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]string, 0, len(s.byAuth))
	for id := range s.byAuth {
		ids = append(ids, id)
	}
	// The credentials' order, so the same lists give the same entries.
	sort.Strings(ids)
	var pages []Page
	for _, id := range ids {
		pages = append(pages, Page{Entries: s.byAuth[id].Entries})
	}
	return Merge(pages...)
}
