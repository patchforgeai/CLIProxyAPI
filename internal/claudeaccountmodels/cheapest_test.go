package claudeaccountmodels

import (
	"reflect"
	"testing"
	"time"
)

// devyre: the models a count is asked on, cheapest first (runtime/executor devyre_token_count.go).
func TestCheapestFirstOrdersByFamilyThenNewest(t *testing.T) {
	entries := []Entry{
		{ID: "claude-opus-5-5", CreatedAt: "2026-10-20T00:00:00Z"},
		{ID: "claude-fable-5-2", CreatedAt: "2026-11-09T00:00:00Z"},
		{ID: "claude-sonnet-5", CreatedAt: "2026-08-01T00:00:00Z"},
		{ID: "claude-haiku-4-5-20251001", CreatedAt: "2025-10-01T00:00:00Z"},
		{ID: "claude-haiku-5-5", CreatedAt: "2026-10-01T00:00:00Z"},
		{ID: "claude-haiku-undated"},
		{ID: "Claude-Haiku-5-5"},
		{ID: " "},
	}
	want := []string{"claude-haiku-5-5", "claude-haiku-4-5-20251001", "claude-haiku-undated", "claude-sonnet-5", "claude-opus-5-5", "claude-fable-5-2"}
	if got := CheapestFirst(entries); !reflect.DeepEqual(got, want) {
		t.Fatalf("CheapestFirst = %v, want %v", got, want)
	}
	if got := CheapestFirst(nil); len(got) != 0 {
		t.Fatalf("CheapestFirst(nil) = %v, want none", got)
	}
}

func TestEverythingIsEachListedModelOnce(t *testing.T) {
	store := NewStore()
	if got := store.Everything(); len(got) != 0 {
		t.Fatalf("an empty store's Everything = %v", got)
	}
	store.Set("b", Learned{At: time.Now(), Entries: []Entry{{ID: "claude-sonnet-5"}, {ID: "claude-haiku-5-5"}}})
	store.Set("a", Learned{At: time.Now(), Entries: []Entry{{ID: "claude-haiku-5-5"}, {ID: "claude-opus-5-5"}}})
	var ids []string
	for _, entry := range store.Everything() {
		ids = append(ids, entry.ID)
	}
	if want := []string{"claude-haiku-5-5", "claude-opus-5-5", "claude-sonnet-5"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("Everything = %v, want %v", ids, want)
	}
}
