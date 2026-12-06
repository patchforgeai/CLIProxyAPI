package auth

// devyre: a refresh the token endpoint keeps refusing in words that end nothing (round 14 of
// Anvil's convenience audit, A/B's F2; devyre/README.md, "A sign-in's life"). A 4xx the provider
// answers itself that names no end (an unknown 4xx, Claude's 401 without an invalid grant, a 403
// that is not Cloudflare's page: tokenrefresh.Kind.Refuses) is a passing failure, tried again in
// five minutes for as long as it lasts, the access token run out meanwhile: before, the account read
// "Reconnecting since …" for good, its sessions waiting with no sign-in offered. The same refusal
// again and again does not pass by itself, so the credential keeps since when every refusal its
// refreshes met has been that one 4xx, in its token file so the count goes on across restarts, and
// lists it (`sign_in.refresh_refused`); a supervising app offers a new sign-in once it has lasted
// for hours with the access token run out, as it does for a token the API keeps refusing. A
// refresh that works, a sign-in that ends, or new tokens forget it; another 4xx starts it again;
// an answer that refuses nothing (a 5xx, a 429, a 408, Cloudflare's page) or none at all says
// nothing of it.

import (
	"strings"
	"time"
)

// MetadataRefreshRefused is the token file's key for the run of the token endpoint's refusals of
// the credential's refreshes: an object with the 4xx they gave (`status`) and since when (`since`,
// RFC 3339).
const MetadataRefreshRefused = "refresh_refused"

// RefreshRefusedOf is since when the token endpoint has refused auth's refreshes with status, every
// refusal they met since then that one, as its token file keeps it; ok false where none is kept.
func RefreshRefusedOf(auth *Auth) (status int, since time.Time, ok bool) {
	if auth == nil || auth.Metadata == nil {
		return 0, time.Time{}, false
	}
	raw, isMap := auth.Metadata[MetadataRefreshRefused].(map[string]any)
	if !isMap {
		return 0, time.Time{}, false
	}
	switch value := raw["status"].(type) {
	case int:
		status = value
	case int64:
		status = int(value)
	case float64:
		status = int(value)
	}
	text, _ := raw["since"].(string)
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(text))
	if err != nil || at.IsZero() || status < 400 || status >= 500 {
		return 0, time.Time{}, false
	}
	return status, at, true
}

// noteRefreshRefusal counts a passing refresh failure toward the run of the token endpoint's
// refusals of auth's refreshes, and reports whether what the token file keeps of it changed: a
// refusal (tokenrefresh.Kind.Refuses) starts it, or starts it again where it gave another 4xx than
// the run's; the run's own 4xx again keeps it; any other outcome leaves it as it was.
func noteRefreshRefusal(auth *Auth, outcome refreshOutcome, now time.Time) bool {
	if auth == nil || !outcome.kind.Refuses(outcome.status) {
		return false
	}
	if status, _, ok := RefreshRefusedOf(auth); ok && status == outcome.status {
		return false
	}
	if auth.Metadata == nil {
		auth.Metadata = make(map[string]any)
	}
	auth.Metadata[MetadataRefreshRefused] = map[string]any{
		"status": outcome.status,
		"since":  now.UTC().Truncate(time.Second).Format(time.RFC3339),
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
