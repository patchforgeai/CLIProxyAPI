package auth

import (
	"testing"
	"time"
)

func TestDevyreARefreshKeepsTheEarlierEndOfTheSignIn(t *testing.T) {
	auth := &Auth{ID: "claude-a.json", Metadata: map[string]any{}}
	if _, ok := SignInEndsAt(auth); ok {
		t.Fatal("a sign-in made before ends were kept has one")
	}
	NoteSignInEnd(auth, "")
	if _, ok := auth.Metadata[MetadataSignInEndsAt]; ok {
		t.Fatal("an answer without an end gave one")
	}
	// A refresh's answer may give a fresh lifetime, not what is left: nothing is learned from it.
	NoteSignInEnd(auth, "2026-12-20T10:00:00Z")
	if _, ok := SignInEndsAt(auth); ok {
		t.Fatal("a sign-in with no kept end learned one from a refresh")
	}
	auth.Metadata[MetadataSignInEndsAt] = "2026-12-20T10:00:00Z" // as its sign-in's answer gave it
	NoteSignInEnd(auth, "2027-01-20T10:00:00Z")
	if got := auth.Metadata[MetadataSignInEndsAt]; got != "2026-12-20T10:00:00Z" {
		t.Fatalf("a later answer moved the end to %v", got)
	}
	NoteSignInEnd(auth, "")
	if got := auth.Metadata[MetadataSignInEndsAt]; got != "2026-12-20T10:00:00Z" {
		t.Fatalf("an answer without an end dropped the kept one: %v", got)
	}
}

// A sign-in made before ends were kept learns its end from two refresh answers four hours apart
// that give the same one, the first held in the token file meanwhile.
func TestDevyreTwoAnswersThatAgreeGiveTheEnd(t *testing.T) {
	auth := &Auth{ID: "claude-a.json", Metadata: map[string]any{}}
	first := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	noteSignInEndAt(auth, "2026-12-08T23:54:00Z", first)
	if _, ok := SignInEndsAt(auth); ok {
		t.Fatal("one answer gave the end")
	}
	held, ok := auth.Metadata[MetadataSignInEndAnswered].(map[string]any)
	if !ok || held["end"] != "2026-12-08T23:54:00Z" || held["at"] != "2026-11-28T09:00:00Z" {
		t.Fatalf("the first answer is not held: %v", auth.Metadata[MetadataSignInEndAnswered])
	}
	if auth.devyreAnsweredEnd != "2026-12-08T23:54:00Z" {
		t.Fatalf("the answer's end is not noted for the log: %q", auth.devyreAnsweredEnd)
	}
	noteSignInEndAt(auth, "2026-12-08T23:54:01Z", first.Add(4*time.Hour))
	if got := auth.Metadata[MetadataSignInEndsAt]; got != "2026-12-08T23:54:00Z" {
		t.Fatalf("two answers that agree kept %v", got)
	}
	if _, ok := auth.Metadata[MetadataSignInEndAnswered]; ok {
		t.Fatal("an answer is still held beside the kept end")
	}
	noteSignInEndAt(auth, "", first.Add(8*time.Hour))
	if auth.devyreAnsweredEnd != "" {
		t.Fatalf("an answer without an end noted %q", auth.devyreAnsweredEnd)
	}
}

// A fresh lifetime at each answer moves the end as far as the answers lie apart: none is kept.
func TestDevyreAFreshLifetimeAtEachAnswerGivesNoEnd(t *testing.T) {
	auth := &Auth{ID: "claude-a.json", Metadata: map[string]any{}}
	first := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	for round := 0; round < 3; round++ {
		at := first.Add(time.Duration(round) * 4 * time.Hour)
		noteSignInEndAt(auth, at.Add(30*24*time.Hour).Format(time.RFC3339), at)
	}
	if _, ok := SignInEndsAt(auth); ok {
		t.Fatalf("a fresh lifetime gave an end: %v", auth.Metadata[MetadataSignInEndsAt])
	}
}

// A new sign-in in place of an old one takes nothing of its end from the file it replaces.
func TestDevyreANewSignInReplacesTheEnd(t *testing.T) {
	record := &Auth{ID: "claude-a.json", Provider: "claude", Metadata: map[string]any{"email": "a@example.com"}}
	MergeExistingAuthMetadata(record, map[string]any{
		"email":              "a@example.com",
		"note":               "kept",
		MetadataSignInEndsAt: "2026-12-01T00:00:00Z",
		MetadataSignInEndAnswered: map[string]any{
			"end": "2026-12-01T00:00:00Z", "at": "2026-11-28T00:00:00Z",
		},
	})
	if _, ok := record.Metadata[MetadataSignInEndsAt]; ok {
		t.Fatalf("the new sign-in took the old one's end: %v", record.Metadata)
	}
	if _, ok := record.Metadata[MetadataSignInEndAnswered]; ok {
		t.Fatalf("the new sign-in took the old one's held answer: %v", record.Metadata)
	}
	if record.Metadata["note"] != "kept" {
		t.Fatalf("the merge dropped what it keeps: %v", record.Metadata)
	}
}
