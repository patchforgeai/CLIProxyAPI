package auth

// devyre: a refresh the token endpoint keeps refusing in words that end nothing (round 14 of
// Anvil's convenience audit, A/B's F2; devyre/README.md, "A sign-in's life"). A 4xx the provider
// answers itself that names no end (an unknown 4xx, Claude's 401 without an invalid grant, a 403
// that is not Cloudflare's page: tokenrefresh.Kind.Refuses) is a passing failure, tried again in
// five minutes for as long as it lasts, the access token run out meanwhile: before, the account read
// "Reconnecting since …" for good, its sessions waiting with no sign-in offered. The same refusal
// again and again does not pass by itself, so the credential keeps the run of its refreshes'
// refusals that said the same (`Refusal`: their OAuth error's code, whatever 4xx carried it, so a
// 400, a 401 and a 403 of the same error are one run, and those with no code, a description alone
// that may say a request's id or a time anew each try included, are one run whatever their
// status), since its first refusal and to its latest, in its token file so the run goes on
// across restarts, and lists it (`sign_in.refresh_refused`). A supervising app offers a new sign-in
// once the run's first and latest refusals are hours apart with the access token run out, as it
// does for a token the API keeps refusing: one stray refusal and hours of no answer (a sleep, a
// network down, a 5xx) is no run of hours. A refresh that works, a sign-in that ends, or new tokens
// forget it; a refusal in other words starts it again; an answer that refuses nothing (a 5xx, a
// 429, a 408, Cloudflare's page) or none at all says nothing of it.

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// MetadataRefreshRefused is the token file's key for the run of the token endpoint's refusals of
// the credential's refreshes (RefreshRefusal): an object with the 4xx the latest gave (`status`),
// its first and latest refusals (`since`, `last`, RFC 3339) and what they said (`refusal`).
const MetadataRefreshRefused = "refresh_refused"

// refusedLastEvery is how late the run's latest refusal may be kept: the token file is written as
// the run starts, its words or its 4xx change, and at most this often as the same refusal comes
// again every five minutes, never at every try.
const refusedLastEvery = 15 * time.Minute

// RefreshRefusal is a run of the token endpoint's refusals of a credential's refreshes that said
// the same, as its token file keeps it.
type RefreshRefusal struct {
	// Status is the 4xx its latest refusal gave.
	Status int
	// Since is its first refusal; Last its latest, at most refusedLastEvery late.
	Since time.Time
	Last  time.Time
	// Refusal names what they said: a digest of their OAuth error (refreshOutcome.words; never the
	// words, which may name an organization), "" where none said any.
	Refusal string
}

// RefreshRefusedOf is the run of the token endpoint's refusals of auth's refreshes, as its token
// file keeps it; ok false where none is kept. One kept by a build before, with no latest refusal
// or words, reads as one refusal at its start, of no words.
func RefreshRefusedOf(auth *Auth) (RefreshRefusal, bool) {
	if auth == nil || auth.Metadata == nil {
		return RefreshRefusal{}, false
	}
	raw, isMap := auth.Metadata[MetadataRefreshRefused].(map[string]any)
	if !isMap {
		return RefreshRefusal{}, false
	}
	var run RefreshRefusal
	switch value := raw["status"].(type) {
	case int:
		run.Status = value
	case int64:
		run.Status = int(value)
	case float64:
		run.Status = int(value)
	}
	since, ok := refusedTime(raw["since"])
	if !ok || run.Status < 400 || run.Status >= 500 {
		return RefreshRefusal{}, false
	}
	run.Since = since
	run.Last = since
	if last, kept := refusedTime(raw["last"]); kept && last.After(since) {
		run.Last = last
	}
	run.Refusal, _ = raw["refusal"].(string)
	return run, true
}

// refusedTime reads one of the run's times.
func refusedTime(value any) (time.Time, bool) {
	text, _ := value.(string)
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(text))
	if err != nil || at.IsZero() {
		return time.Time{}, false
	}
	return at, true
}

// refusalOf names what a refusal said (RefreshRefusal.Refusal): a digest of its OAuth error's
// words, the case and spacing of them aside; "" for none.
func refusalOf(words string) string {
	words = strings.ToLower(strings.Join(strings.Fields(words), " "))
	if words == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(words))
	return hex.EncodeToString(sum[:6])
}

// noteRefreshRefusal counts a passing refresh failure toward the run of the token endpoint's
// refusals of auth's refreshes, and reports whether what the token file keeps of it changed: a
// refusal (tokenrefresh.Kind.Refuses) starts it, or starts it again where it said other words than
// the run's; one of the run's words again, whatever its 4xx, goes on with it, its latest refusal
// kept (refusedLastEvery); any other outcome leaves it as it was.
func noteRefreshRefusal(auth *Auth, outcome refreshOutcome, now time.Time) bool {
	if auth == nil || !outcome.kind.Refuses(outcome.status) {
		return false
	}
	now = now.UTC().Truncate(time.Second)
	refusal := refusalOf(outcome.words)
	run, ok := RefreshRefusedOf(auth)
	switch {
	case !ok || run.Refusal != refusal:
		run = RefreshRefusal{Status: outcome.status, Since: now, Last: now, Refusal: refusal}
	case run.Status == outcome.status && now.Sub(run.Last) < refusedLastEvery:
		return false
	default:
		run.Status = outcome.status
		if now.After(run.Last) {
			run.Last = now
		}
	}
	if auth.Metadata == nil {
		auth.Metadata = make(map[string]any)
	}
	auth.Metadata[MetadataRefreshRefused] = map[string]any{
		"status":  run.Status,
		"since":   run.Since.UTC().Format(time.RFC3339),
		"last":    run.Last.UTC().Format(time.RFC3339),
		"refusal": run.Refusal,
	}
	return true
}

// forgetRefreshRefusal forgets the run of the token endpoint's refusals: a refresh worked, or the
// sign-in ended.
func forgetRefreshRefusal(auth *Auth) {
	if auth != nil && auth.Metadata != nil {
		delete(auth.Metadata, MetadataRefreshRefused)
	}
}
