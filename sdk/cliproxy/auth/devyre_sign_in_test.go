package auth

import (
	"context"
	"net/http"
	"strings"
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

// devyre: an access token the provider's API refused, with the refreshes fine, is listed as
// retrying at the router's next try, never as nothing (round 4's F1: a supervising app read the
// "unauthorized" status of a token the router retries in 30 minutes as signed out, and pushed it).
func TestDevyreAnAccessTokenTheAPIRefusedIsListedAsRetrying(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })

	for _, model := range []string{"", "model-a"} {
		m, auth := devyreRenewedManager(t, "model-a")
		if status := SignInListedStatusOf(auth, time.Now()); status.State != SignInFine {
			t.Fatalf("a fresh credential is listed %+v", status)
		}
		m.MarkResult(context.Background(), Result{
			AuthID: auth.ID, Provider: auth.Provider, Model: model,
			Success: false, Error: &Error{HTTPStatus: http.StatusUnauthorized, Message: `{"type":"error","error":{"type":"authentication_error","message":"Invalid bearer token"}}`},
		})
		refused, _ := m.GetByID(auth.ID)
		status := SignInListedStatusOf(refused, time.Now())
		if status.State != SignInRetrying || status.Reason != SignInReasonUnauthorized ||
			status.NextTryAt.Before(time.Now().Add(25*time.Minute)) || !strings.Contains(status.Answer, "authentication_error") {
			t.Fatalf("model %q: listed %+v, want retrying at the router's next try", model, status)
		}
		// Its own sign-in's life says nothing of it: a refresh's lines stay as they were.
		if own := SignInStatusOf(refused); own.State != SignInFine {
			t.Fatalf("model %q: the refreshes' status is %+v", model, own)
		}
		// Past its next try, or served again, it is fine.
		if past := SignInListedStatusOf(refused, refused.NextRetryAfter.Add(time.Second)); past.State != SignInFine {
			t.Fatalf("model %q: past its next try it is listed %+v", model, past)
		}
		m.MarkResult(context.Background(), Result{AuthID: auth.ID, Provider: auth.Provider, Model: model, Success: true})
		served, _ := m.GetByID(auth.ID)
		if status := SignInListedStatusOf(served, time.Now()); status.State != SignInFine {
			t.Fatalf("model %q: served again, it is listed %+v", model, status)
		}
	}
}

// A 401 for one model while another serves holds that model alone: the credential is not listed.
func TestDevyreAnAPIRefusalOfOneModelBesideOneThatServesIsNotListed(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })

	m, auth := devyreRenewedManager(t, "model-a", "model-b")
	m.MarkResult(context.Background(), Result{AuthID: auth.ID, Provider: auth.Provider, Model: "model-a", Success: true})
	m.MarkResult(context.Background(), Result{
		AuthID: auth.ID, Provider: auth.Provider, Model: "model-b",
		Success: false, Error: &Error{HTTPStatus: http.StatusUnauthorized, Message: "unauthorized"},
	})
	current, _ := m.GetByID(auth.ID)
	if status := SignInListedStatusOf(current, time.Now()); status.State != SignInFine {
		t.Fatalf("listed %+v beside a model that serves", status)
	}
}

// devyreRenewedManager is newCooldownMonotonicManager's, its credential one the router renews: an
// OAuth sign-in with its tokens (an API key's 401 is no passing refusal).
func devyreRenewedManager(t *testing.T, models ...string) (*Manager, *Auth) {
	t.Helper()
	m, auth := newCooldownMonotonicManager(t, models...)
	current, _ := m.GetByID(auth.ID)
	current.Metadata = map[string]any{"access_token": "devyre-test-access", "refresh_token": "devyre-test-refresh"}
	if _, err := m.Update(WithSkipPersist(context.Background()), current); err != nil {
		t.Fatal(err)
	}
	renewed, _ := m.GetByID(auth.ID)
	return m, renewed
}

// An API key's 401 is the key refused: no passing refusal, nothing renews it.
func TestDevyreAnAPIKeysRefusalIsNoPassingOne(t *testing.T) {
	previous := quotaCooldownDisabled.Load()
	quotaCooldownDisabled.Store(false)
	t.Cleanup(func() { quotaCooldownDisabled.Store(previous) })
	m, auth := newCooldownMonotonicManager(t, "model-a")
	m.MarkResult(context.Background(), Result{
		AuthID: auth.ID, Provider: auth.Provider, Model: "model-a",
		Success: false, Error: &Error{HTTPStatus: http.StatusUnauthorized, Message: "invalid x-api-key"},
	})
	refused, _ := m.GetByID(auth.ID)
	if _, passing := devyreAPIRefusalHold(refused, "model-a", time.Now()); passing {
		t.Fatal("an API key's 401 reads as a passing refusal")
	}
	if status := SignInListedStatusOf(refused, time.Now()); status.State != SignInFine {
		t.Fatalf("an API key's 401 is listed %+v", status)
	}
}

// Round 5 of Anvil's convenience audit, finding 1: a credential replaced by one with the same
// tokens (the watcher's first load just after the port opens, a config reload of an API key, a
// file read again) keeps what its last replies said of its limits, its readings' header windows;
// one with another key starts without them.
func TestDevyreAReplacementWithTheSameTokensKeepsItsQuotaSnapshot(t *testing.T) {
	ctx := WithSkipPersist(context.Background())
	m := NewManager(nil, nil, nil)
	observed := time.Now().Add(-time.Minute).Truncate(time.Second)
	signals := map[string]string{"Anthropic-Ratelimit-Unified-7d_oi-Status": "rejected"}
	auth := &Auth{ID: "claude:apikey:devyre", Provider: "claude", Attributes: map[string]string{AttributeAPIKey: "key-a"},
		Quota: QuotaState{Signals: signals, ObservedAt: observed}}
	if _, errRegister := m.Register(ctx, auth); errRegister != nil {
		t.Fatal(errRegister)
	}
	if _, errUpdate := m.Update(ctx, &Auth{ID: auth.ID, Provider: "claude", Attributes: map[string]string{AttributeAPIKey: "key-a"}}); errUpdate != nil {
		t.Fatal(errUpdate)
	}
	current, _ := m.GetByID(auth.ID)
	if !current.Quota.ObservedAt.Equal(observed) || current.Quota.Signals["Anthropic-Ratelimit-Unified-7d_oi-Status"] != "rejected" {
		t.Fatalf("quota after a replacement with the same key: %+v, want the snapshot kept", current.Quota)
	}
	if _, errUpdate := m.Update(ctx, &Auth{ID: auth.ID, Provider: "claude", Attributes: map[string]string{AttributeAPIKey: "key-b"}}); errUpdate != nil {
		t.Fatal(errUpdate)
	}
	if current, _ = m.GetByID(auth.ID); len(current.Quota.Signals) != 0 {
		t.Fatalf("quota after another key: %+v, want none of the other key's", current.Quota)
	}
}
