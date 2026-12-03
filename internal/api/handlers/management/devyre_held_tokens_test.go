package management

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authseal"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyre: the long-lived tokens held for the account's other computers (devyre_held_tokens.go),
// and the attack on the carry's first round (attack-carry-tokens: M1, M2, m1, m2 and a tie), each
// a probe of that attack made a test. Every token here is made up; no revocation and no check
// reaches Anthropic (devyreRevokeLongLived, devyreCheckCarriedToken).

// devyreEndings has every revocation succeed, and returns the tokens ended.
func devyreEndings(t *testing.T) *[]string {
	t.Helper()
	ended := []string{}
	previous := devyreRevokeLongLived
	devyreRevokeLongLived = func(_ context.Context, _ *Handler, token *devyreLongLivedToken) claude.RevokeOutcome {
		ended = append(ended, token.accessToken)
		return claude.RevokeEnded
	}
	t.Cleanup(func() { devyreRevokeLongLived = previous })
	return &ended
}

// devyreSaid is what a stand-in revocation says: ended, or left.
func devyreSaid(ended bool) claude.RevokeOutcome {
	if ended {
		return claude.RevokeEnded
	}
	return claude.RevokeLeft
}

// devyreHeldFile is ada's file holding token (made at madeAt, given to another computer), and the
// ledger holding older, which token replaced here while it served another computer.
func devyreHeldFile(t *testing.T, authDir, token string, madeAt time.Time, older string, olderAt time.Time) *Handler {
	t.Helper()
	name := devyreCarryFileName()
	before := devyreCarryMetadata(older, olderAt)
	before[coreauth.MetadataCarriedOut] = true
	manager := devyreLongLivedFile(t, authDir, name, before)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	h.tokenStore = &memoryAuthStore{}
	now := time.Now()
	after := devyreCarryMetadata(token, madeAt)
	after[coreauth.MetadataCarriedOut] = true
	record := &coreauth.Auth{ID: name, Provider: "claude", FileName: name, Metadata: after,
		Attributes: map[string]string{"path": filepath.Join(authDir, name)}}
	h.devyreKeepReplacedTokens(record, name, token, false, "", now)
	if _, err := manager.Update(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	if listed := h.devyreHeld().listed(); len(listed) != 1 || listed[0]["made_at"] != claude.SignedInAtText(olderAt) {
		t.Fatalf("held %v, want the older token", listed)
	}
	return h
}

func devyreRemove(t *testing.T, h *Handler, query string) map[string]any {
	t.Helper()
	status, answer := devyreCarryCall(t, h.DeleteAuthFile, http.MethodDelete,
		"/v8/management/credentials?"+query+"name="+url.QueryEscape(devyreCarryFileName()), nil)
	if status != http.StatusOK {
		t.Fatalf("removal: %d %v", status, answer)
	}
	return answer
}

// M2: a removal here (the newer token held nowhere else, so ended) never ends the older token the
// ledger holds for a computer away that still serves with it; nor does a removal from every
// computer, which ends the file's token: the app's release ends the held one once no computer
// serves with it (the carry's second attack).
func TestDevyreARemovalHereNeverEndsATokenHeldForAnotherComputer(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	authDir := t.TempDir()
	made := time.Now().Add(-time.Hour)
	h := devyreHeldFile(t, authDir, "devyre-test-new", made, "devyre-test-held", made.Add(-24*time.Hour))
	if answer := devyreRemove(t, h, ""); answer["long_lived_token"] != "ended" {
		t.Fatalf("answered %v, want the file's token ended", answer)
	}
	if len(*ended) != 1 || (*ended)[0] != "devyre-test-new" {
		t.Fatalf("ended %v, want the file's token alone: the held one serves a computer away", *ended)
	}
	if listed := h.devyreHeld().listed(); len(listed) != 1 || listed[0]["removed"] != nil {
		t.Fatalf("held %v, want the token held for the computer away still held", listed)
	}

	// From every computer (`end_held`, as an app of round 2 asked): the held one stays held.
	*ended = nil
	h = devyreHeldFile(t, t.TempDir(), "devyre-test-new", made, "devyre-test-held", made.Add(-24*time.Hour))
	if answer := devyreRemove(t, h, "end_held=1&"); answer["long_lived_token"] != "ended" {
		t.Fatalf("answered %v, want the file's token ended", answer)
	}
	if len(*ended) != 1 || (*ended)[0] != "devyre-test-new" {
		t.Fatalf("ended %v, want the file's token alone", *ended)
	}
	if listed := h.devyreHeld().listed(); len(listed) != 1 {
		t.Fatalf("held %v, want the held token until the app releases it", listed)
	}
}

// m1: a removal here while another computer may serve with the token holds it, recorded, until the
// app releases it (then ended at once); a token never given out or carried in is ended at once.
func TestDevyreARemovalHereHoldsATokenAnotherComputerMayServeWith(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	authDir := t.TempDir()
	name := devyreCarryFileName()
	made := time.Now().Add(-time.Hour)
	given := devyreCarryMetadata("devyre-test-given", made)
	given[coreauth.MetadataCarriedIn] = true
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, given))
	h.tokenStore = &memoryAuthStore{}
	if answer := devyreRemove(t, h, "hold_token=1&"); answer["long_lived_token"] != "held" || len(*ended) != 0 {
		t.Fatalf("answered %v after ending %v, want the token held", answer, *ended)
	}
	if _, still := h.authManager.GetByID(name); still {
		t.Fatal("the credential is still here")
	}
	listed := h.devyreHeld().listed()
	if len(listed) != 1 || listed[0]["removed"] != true || listed[0]["name"] != name {
		t.Fatalf("held %v, want the removed account's token", listed)
	}
	h.devyreSettleReplacedTokens(context.Background(), time.Now().Add(time.Hour))
	if len(*ended) != 0 {
		t.Fatalf("ended %v while held", *ended)
	}
	status, answer := devyreCarryCall(t, h.DevyreCarryRelease, http.MethodPost, "/v8/management/credentials/carry/release",
		map[string]any{"name": name, "made_at": claude.SignedInAtText(made)})
	if status != http.StatusOK || answer["released"] != float64(1) {
		t.Fatalf("release: %d %v", status, answer)
	}
	h.devyreSettleReplacedTokens(context.Background(), time.Now())
	if len(*ended) != 1 || (*ended)[0] != "devyre-test-given" {
		t.Fatalf("ended %v, want the released token at once", *ended)
	}

	// Never shared: nothing to hold it for.
	*ended = nil
	authDir = t.TempDir()
	h = NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, devyreCarryMetadata("devyre-test-own", made)))
	h.tokenStore = &memoryAuthStore{}
	if answer := devyreRemove(t, h, "hold_token=1&"); answer["long_lived_token"] != "ended" || len(*ended) != 1 {
		t.Fatalf("answered %v after ending %v, want a token never shared ended", answer, *ended)
	}
}

// m2 and the carry's second attack (a nit): a removal as this computer leaves the account
// (`keep_token`, as `hold_token`) lets no token go unended or unrecorded: the file's token, given
// out, is held in the ledger for the account it was given under; the replaced ones the file kept
// to end are ended from the ledger once due; and the ones held for the other computers stay held.
func TestDevyreAKeptRemovalLetsNoTokenGoUnended(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	authDir := t.TempDir()
	name := devyreCarryFileName()
	made := time.Now().Add(-time.Hour)
	h := devyreHeldFile(t, authDir, "devyre-test-new", made, "devyre-test-held", made.Add(-24*time.Hour))
	// And one the file kept to end, never shared, due in ten minutes.
	cur, _ := h.authManager.GetByID(name)
	updated := cur.Clone()
	updated.Metadata[coreauth.MetadataCarriedFor] = []string{"acct-a"}
	devyreSetReplacedTokens(updated.Metadata, []devyreReplacedToken{{
		AccessToken: "devyre-test-due", DueAt: time.Now().Add(devyreReplacedTokenGrace).UTC().Format(time.RFC3339),
	}})
	if _, err := h.authManager.Update(context.Background(), updated); err != nil {
		t.Fatal(err)
	}
	if answer := devyreRemove(t, h, "keep_token=1&"); answer["long_lived_token"] != "held" || len(*ended) != 0 {
		t.Fatalf("answered %v after ending %v, want the token held and nothing ended now", answer, *ended)
	}
	if _, still := h.authManager.GetByID(name); still {
		t.Fatal("still held")
	}
	h.devyreSettleReplacedTokens(context.Background(), time.Now().Add(devyreReplacedTokenGrace+time.Minute))
	if len(*ended) != 1 || (*ended)[0] != "devyre-test-due" {
		t.Fatalf("ended %v, want the token the file kept to end, once due", *ended)
	}
	listed := h.devyreHeld().listed()
	if len(listed) != 2 || listed[0]["made_at"] != claude.SignedInAtText(made.Add(-24*time.Hour)) ||
		listed[1]["made_at"] != claude.SignedInAtText(made) || listed[1]["removed"] != true {
		t.Fatalf("held %v, want the token held for the other computers and the file's token, recorded", listed)
	}
	if accounts, _ := listed[1]["for"].([]string); len(accounts) != 1 || accounts[0] != "acct-a" {
		t.Fatalf("the file's token held for %v, want the account it was given under", listed[1]["for"])
	}
}

// A tie: a token made in the same second as the one held here (as files from before signed_in_at
// keep their making) is another token, not the one held: the greater digest wins on every
// computer, so the two computers settle on one.
func TestDevyreATieIsNotReadAsTheSameToken(t *testing.T) {
	devyreSealed(t)
	t.Setenv("MANAGEMENT_PASSWORD", "")
	devyreEndings(t)
	made := time.Now().Add(-time.Hour).Truncate(time.Second)
	carry := func(mine, theirs string) map[string]any {
		authDir := t.TempDir()
		name := devyreCarryFileName()
		h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, devyreCarryMetadata(mine, made)))
		h.tokenStore = &memoryAuthStore{}
		metadata := devyreCarryMetadata(theirs, made)
		_, answer := devyreCarryCall(t, h.DevyreCarryIn, http.MethodPost, "/v8/management/credentials/carry", map[string]any{"carry": map[string]any{
			"made_at": metadata[coreauth.MetadataSignedInAt], "access_token": theirs,
			"expired": metadata["expired"], "ends_at": metadata[coreauth.MetadataSignInEndsAt], "scope": claude.LongLivedScope,
			"email": "ada@example.com", "account_uuid": devyreCarryAccount, "organization_uuid": devyreCarryOrg,
		}})
		return answer
	}
	a, b := "devyre-test-mine", "devyre-test-theirs"
	winner, loser := a, b
	if coreauth.CarriedTokenDigest(b) > coreauth.CarriedTokenDigest(a) {
		winner, loser = b, a
	}
	if answer := carry(loser, winner); answer["status"] != "carried" {
		t.Fatalf("the winner carried to the loser: %v, want it taken", answer)
	}
	if answer := carry(winner, loser); answer["error"] != "newer_held" {
		t.Fatalf("the loser carried to the winner: %v, want newer_held", answer)
	}
	if answer := carry(a, a); answer["status"] != "held" {
		t.Fatalf("the very token: %v, want held", answer)
	}
}

// M1: before a carried token replaces a sign-in that serves here, the API is asked once whether it
// takes it: one it ended is refused (`revoked` or `ended`, so the app tells the computer that
// gave it), one no 200 proved waits (`unchecked`); the token here is kept either way. Where the
// sign-in here ended, nothing is lost, and none is asked.
func TestDevyreACarriedTokenTheAPIEndedNeverReplacesOneThatServes(t *testing.T) {
	devyreSealed(t)
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	made := time.Now().Add(-2 * time.Hour)
	carryTo := func(t *testing.T, mine map[string]any) (*memoryAuthStore, int, map[string]any) {
		authDir := t.TempDir()
		h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, devyreCarryFileName(), mine))
		store := &memoryAuthStore{}
		h.tokenStore = store
		metadata := devyreCarryMetadata("devyre-test-newest", made.Add(time.Hour))
		status, answer := devyreCarryCall(t, h.DevyreCarryIn, http.MethodPost, "/v8/management/credentials/carry", map[string]any{"carry": map[string]any{
			"made_at": metadata[coreauth.MetadataSignedInAt], "access_token": "devyre-test-newest",
			"expired": metadata["expired"], "ends_at": metadata[coreauth.MetadataSignInEndsAt], "scope": claude.LongLivedScope,
			"email": "ada@example.com", "account_uuid": devyreCarryAccount, "organization_uuid": devyreCarryOrg,
		}})
		return store, status, answer
	}
	checks := devyreCarryChecks(t, http.StatusUnauthorized, tokenrefresh.KindRevoked)
	store, status, answer := carryTo(t, devyreCarryMetadata("devyre-test-working", made))
	if status != http.StatusConflict || answer["error"] != "revoked" || len(store.items) != 0 || *checks != 1 {
		t.Fatalf("a revoked token: %d %v, %d kept after %d checks: want it refused, the working one kept", status, answer, len(store.items), *checks)
	}
	devyreCarryChecks(t, 0, "")
	store, status, answer = carryTo(t, devyreCarryMetadata("devyre-test-working", made))
	if status != http.StatusServiceUnavailable || answer["error"] != "unchecked" || len(store.items) != 0 {
		t.Fatalf("no answer: %d %v, want it asked again later", status, answer)
	}
	// Only a 200 proves it works (the carry's second attack): a 429, a 408, a 5xx, and Claude's
	// refusal of the account for its terms, each waits.
	for _, passes := range []int{http.StatusTooManyRequests, http.StatusRequestTimeout, http.StatusBadGateway, http.StatusForbidden} {
		devyreCarryChecks(t, passes, "")
		if store, status, answer = carryTo(t, devyreCarryMetadata("devyre-test-working", made)); status != http.StatusServiceUnavailable || answer["error"] != "unchecked" || len(store.items) != 0 {
			t.Fatalf("a check answered %d: %d %v, want it asked again later, the working one kept", passes, status, answer)
		}
	}
	// Ended here: taken unasked.
	checks = devyreCarryChecks(t, http.StatusUnauthorized, tokenrefresh.KindRevoked)
	gone := devyreCarryMetadata("devyre-test-gone", made)
	gone[coreauth.MetadataSignInEnded] = map[string]any{"reason": "revoked", "at": time.Now().UTC().Format(time.RFC3339)}
	if _, status, answer = carryTo(t, gone); status != http.StatusOK || answer["status"] != "carried" || *checks != 0 {
		t.Fatalf("ended here: %d %v after %d checks, want it taken unasked", status, answer, *checks)
	}
	if len(*ended) != 0 {
		t.Fatalf("ended %v", *ended)
	}
}

// A token given to another computer is marked so before it leaves, and held once a newer one
// replaces it here; one never given out nor carried in is ended ten minutes after, as before.
func TestDevyreAGivenOutTokenIsHeldOnceReplaced(t *testing.T) {
	devyreSealed(t)
	authDir := t.TempDir()
	name := devyreCarryFileName()
	made := time.Now().Add(-time.Hour)
	manager := devyreLongLivedFile(t, authDir, name, devyreCarryMetadata("devyre-test-own", made))
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	replace := func() {
		t.Helper()
		record := &coreauth.Auth{ID: name, Provider: "claude", FileName: name, Metadata: devyreCarryMetadata("devyre-test-next", time.Now())}
		h.devyreKeepReplacedTokens(record, name, "devyre-test-next", false, "", time.Now())
		if replaced := devyreReplacedTokensOf(record); len(replaced) != 1 || replaced[0].AccessToken != "devyre-test-own" {
			t.Fatalf("replaced %+v, want a token never shared kept in the file to end", replaced)
		}
	}
	replace()
	if listed := h.devyreHeld().listed(); len(listed) != 0 {
		t.Fatalf("held %v, want none", listed)
	}
	if status, _ := devyreCarryCall(t, h.DevyreCarryOut, http.MethodGet, "/v8/management/credentials/carry?name="+url.QueryEscape(name), nil); status != http.StatusOK {
		t.Fatalf("given: %d", status)
	}
	cur, _ := manager.GetByID(name)
	if !coreauth.CarriedOut(cur) {
		t.Fatal("not marked given out")
	}
	record := &coreauth.Auth{ID: name, Provider: "claude", FileName: name, Metadata: devyreCarryMetadata("devyre-test-next", time.Now())}
	h.devyreKeepReplacedTokens(record, name, "devyre-test-next", false, "", time.Now())
	if replaced := devyreReplacedTokensOf(record); len(replaced) != 0 {
		t.Fatalf("the file keeps %+v, want the given token held in the ledger", replaced)
	}
	if listed := h.devyreHeld().listed(); len(listed) != 1 {
		t.Fatalf("held %v, want the given token", listed)
	}
}

// The ledger outlives the router: sealed at rest as the token files are, read again at a start.
func TestDevyreTheLedgerIsSealedAndOutlivesARestart(t *testing.T) {
	devyreSealed(t)
	authDir := t.TempDir()
	made := time.Now().Add(-time.Hour)
	h := devyreHeldFile(t, authDir, "devyre-test-new", made, "devyre-test-held", made.Add(-time.Hour))
	raw, err := os.ReadFile(filepath.Join(authDir, devyreHeldTokensFile))
	if err != nil || !authseal.IsSealed(raw) {
		t.Fatalf("the ledger's file: %v, sealed %v", err, authseal.IsSealed(raw))
	}
	again := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, h.authManager)
	if listed := again.devyreHeld().listed(); len(listed) != 1 || listed[0]["digest"] != coreauth.CarriedTokenDigest("devyre-test-held") {
		t.Fatalf("after a restart: %v, want the held token", listed)
	}
}

// The listing names each long-lived token by its digest beside its making, and says when it last
// served here (`served_at`): the app releases a token it replaced only after that.
func TestDevyreTheListingSaysWhenTheTokenServed(t *testing.T) {
	authDir := t.TempDir()
	name := devyreCarryFileName()
	manager := devyreLongLivedFile(t, authDir, name, devyreCarryMetadata("devyre-test-carried", time.Now().Add(-time.Hour)))
	cur, _ := manager.GetByID(name)
	entry := gin.H{}
	devyreAddSignIn(entry, cur)
	signIn := entry["sign_in"].(gin.H)
	if signIn["digest"] != coreauth.CarriedTokenDigest("devyre-test-carried") || signIn["served_at"] != nil {
		t.Fatalf("listed %v, want its digest and no served_at before a request worked", signIn)
	}
	manager.MarkResult(context.Background(), coreauth.Result{AuthID: name, Provider: "claude", Success: true})
	cur, _ = manager.GetByID(name)
	entry = gin.H{}
	devyreAddSignIn(entry, cur)
	if served, ok := entry["sign_in"].(gin.H)["served_at"].(time.Time); !ok || time.Since(served) > time.Minute {
		t.Fatalf("listed %v, want served_at once a request worked", entry["sign_in"])
	}
}

// While another computer of the account serves with a held token, the app says so and its
// backstop is put off; and no held token is ended at its backstop in the first hour of a run, while
// the app says what it knows.
func TestDevyreAHeldTokenAnotherComputerServesWithIsHeldOn(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	made := time.Now().Add(-time.Hour)
	h := devyreHeldFile(t, t.TempDir(), "devyre-test-new", made, "devyre-test-held", made.Add(-time.Hour))
	later := time.Now().Add(devyreReplacedHeldFor - time.Hour)
	if released, err := h.devyreHeld().release(devyreCarryFileName(), made.Add(-time.Hour), "", devyreReleaseRenew, later); err != nil || len(released) != 1 {
		t.Fatalf("renewed %d: %v", len(released), err)
	}
	h.devyreSettleReplacedTokens(context.Background(), time.Now().Add(devyreReplacedHeldFor+time.Hour))
	if len(*ended) != 0 || len(h.devyreHeld().listed()) != 1 {
		t.Fatalf("ended %v at the old backstop, want it held on", *ended)
	}
	status, answer := devyreCarryCall(t, h.DevyreCarryRelease, http.MethodPost, "/v8/management/credentials/carry/release",
		map[string]any{"name": devyreCarryFileName(), "made_at": claude.SignedInAtText(made.Add(-time.Hour)), "renew": true})
	if status != http.StatusOK || answer["released"] != float64(1) {
		t.Fatalf("renew: %d %v", status, answer)
	}

	h = devyreHeldFile(t, t.TempDir(), "devyre-test-new", made, "devyre-test-held", made.Add(-time.Hour))
	started := devyreRouterStarted
	devyreRouterStarted = time.Now().Add(devyreReplacedHeldFor)
	t.Cleanup(func() { devyreRouterStarted = started })
	h.devyreSettleReplacedTokens(context.Background(), time.Now().Add(devyreReplacedHeldFor+time.Minute))
	if len(*ended) != 0 {
		t.Fatalf("ended %v in a run's first hour", *ended)
	}
	h.devyreSettleReplacedTokens(context.Background(), time.Now().Add(devyreReplacedHeldFor+devyreHeldStartGrace+time.Minute))
	if len(*ended) != 1 || (*ended)[0] != "devyre-test-held" {
		t.Fatalf("ended %v, want the held token at its backstop past the first hour", *ended)
	}
}

// devyreCarryInto carries a made-up token made at madeAt into h under the cloud account `for`,
// and puts the file kept where the manager holds it, as the router's watcher does.
func devyreCarryInto(t *testing.T, h *Handler, store *memoryAuthStore, token string, madeAt time.Time, account string) (int, map[string]any) {
	t.Helper()
	metadata := devyreCarryMetadata(token, madeAt)
	status, answer := devyreCarryCall(t, h.DevyreCarryIn, http.MethodPost, "/v8/management/credentials/carry", map[string]any{
		"carry": map[string]any{
			"made_at": metadata[coreauth.MetadataSignedInAt], "access_token": token,
			"expired": metadata["expired"], "ends_at": metadata[coreauth.MetadataSignInEndsAt], "scope": claude.LongLivedScope,
			"email": "ada@example.com", "account_uuid": devyreCarryAccount, "organization_uuid": devyreCarryOrg,
		},
		"for": account,
	})
	if saved := store.items[devyreCarryFileName()]; saved != nil && answer["status"] == "carried" {
		if _, err := h.authManager.Update(context.Background(), saved); err != nil {
			t.Fatal(err)
		}
	}
	return status, answer
}

// The carry's second attack (M1, its probe): a computer's own token, never given out, that a
// carried one replaced was ended ten minutes later whether or not the carried one ever served.
// Every token a carried one replaces is held, for the account it was carried under, and ended only
// once the app releases it: the carried one served here, and no computer serves with the old one.
func TestDevyreAnOwnTokenEndsOnlyOnceTheCarriedOneThatReplacedItServed(t *testing.T) {
	devyreSealed(t)
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	authDir := t.TempDir()
	name := devyreCarryFileName()
	made := time.Now().Add(-2 * time.Hour)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, devyreCarryMetadata("devyre-test-mine", made)))
	store := &memoryAuthStore{}
	h.tokenStore = store
	if status, answer := devyreCarryInto(t, h, store, "devyre-test-theirs", made.Add(time.Hour), "acct-a"); answer["status"] != "carried" {
		t.Fatalf("%d %v, want the newer token carried", status, answer)
	}
	saved := store.items[name]
	if replaced := devyreReplacedTokensOf(saved); len(replaced) != 0 {
		t.Fatalf("the file keeps %+v to end, want the own token held in the ledger", replaced)
	}
	if accounts := coreauth.CarriedFor(saved); len(accounts) != 1 || accounts[0] != "acct-a" {
		t.Fatalf("carried for %v, want the account it was carried under", accounts)
	}
	listed := h.devyreHeld().listed()
	if len(listed) != 1 || listed[0]["made_at"] != claude.SignedInAtText(made) || listed[0]["held_at"] == "" {
		t.Fatalf("held %v, want the own token, with when it was held", listed)
	}
	if accounts, _ := listed[0]["for"].([]string); len(accounts) != 1 || accounts[0] != "acct-a" {
		t.Fatalf("held for %v, want the account it was carried under", listed[0]["for"])
	}
	// Never served: not ended past the grace, nor a day later.
	for _, at := range []time.Duration{11 * time.Minute, 24 * time.Hour} {
		h.devyreSettleReplacedTokens(context.Background(), time.Now().Add(at))
		if len(*ended) != 0 {
			t.Fatalf("ended %v %v after the carry, though the carried token never served", *ended, at)
		}
	}
	// It served, and the app released the own token: ended once its grace passed.
	if released, err := h.devyreHeld().release(name, made, coreauth.CarriedTokenDigest("devyre-test-mine"), devyreReleaseOnceDue, time.Now()); err != nil || len(released) != 1 {
		t.Fatalf("released %d: %v", len(released), err)
	}
	h.devyreSettleReplacedTokens(context.Background(), time.Now().Add(devyreReplacedTokenGrace+time.Minute))
	if len(*ended) != 1 || (*ended)[0] != "devyre-test-mine" {
		t.Fatalf("ended %v, want the own token once released", *ended)
	}
}

// The carry's second attack (M1, its probe): a check answered 429 swapped the working token for
// one nobody saw work. Only a 200 proves a carried token works.
func TestDevyreACheckAnswered429NeverSwaps(t *testing.T) {
	devyreSealed(t)
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	devyreCarryChecks(t, http.StatusTooManyRequests, "")
	authDir := t.TempDir()
	made := time.Now().Add(-2 * time.Hour)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, devyreCarryFileName(), devyreCarryMetadata("devyre-test-mine", made)))
	store := &memoryAuthStore{}
	h.tokenStore = store
	status, answer := devyreCarryInto(t, h, store, "devyre-test-theirs", made.Add(time.Hour), "acct-a")
	if status != http.StatusServiceUnavailable || answer["error"] != "unchecked" || len(store.items) != 0 || len(*ended) != 0 {
		t.Fatalf("%d %v, kept %d, ended %v: want the working token kept and nothing ended", status, answer, len(store.items), *ended)
	}
}

// devyreRevokesAs has each revocation answer as outcomes says in turn (the last one on), and
// counts them.
func devyreRevokesAs(t *testing.T, outcomes ...claude.RevokeOutcome) *int {
	t.Helper()
	asked := 0
	previous := devyreRevokeLongLived
	devyreRevokeLongLived = func(context.Context, *Handler, *devyreLongLivedToken) claude.RevokeOutcome {
		asked++
		return outcomes[min(asked, len(outcomes))-1]
	}
	t.Cleanup(func() { devyreRevokeLongLived = previous })
	return &asked
}

// The carry's second attack (finding 2, its probe): one failed attempt at a released token's end
// (no answer: the network was down at the tick) let it go for good, left at Anthropic. No answer
// is asked again after a wait that grows, and left only once none came for devyreUnansweredFor;
// an answer that proves nothing leaves it at once, as before.
func TestDevyreAHeldTokenIsNotLeftWhileNoAnswerComes(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	asked := devyreRevokesAs(t, claude.RevokeUnanswered, claude.RevokeEnded)
	made := time.Now().Add(-time.Hour)
	h := devyreHeldFile(t, t.TempDir(), "devyre-test-new", made, "devyre-test-held", made.Add(-24*time.Hour))
	release := func() {
		t.Helper()
		if _, err := h.devyreHeld().release(devyreCarryFileName(), made.Add(-24*time.Hour), "", devyreReleaseOnceDue, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	release()
	// Due once ten minutes from when it was replaced have passed.
	now := time.Now().Add(devyreReplacedTokenGrace + time.Minute)
	h.devyreSettleHeld(context.Background(), now)
	listed := h.devyreHeld().listed()
	if *asked != 1 || len(listed) != 1 || listed[0]["left_at"] != nil {
		t.Fatalf("asked %d, held %v: want it held after no answer, never left", *asked, listed)
	}
	// Not before its wait is over.
	h.devyreSettleHeld(context.Background(), now.Add(devyreRetryWaits[0]-time.Minute))
	if *asked != 1 {
		t.Fatalf("asked %d times before the wait was over", *asked)
	}
	h.devyreSettleHeld(context.Background(), now.Add(devyreRetryWaits[0]+time.Minute))
	if *asked != 2 || len(h.devyreHeld().listed()) != 0 {
		t.Fatalf("asked %d, held %v: want it ended at its second ask", *asked, h.devyreHeld().listed())
	}

	// No answer for devyreUnansweredFor: left, and said so.
	asked = devyreRevokesAs(t, claude.RevokeUnanswered)
	h = devyreHeldFile(t, t.TempDir(), "devyre-test-new", made, "devyre-test-held", made.Add(-24*time.Hour))
	release()
	for at := now; ; at = at.Add(6 * time.Hour) {
		h.devyreSettleHeld(context.Background(), at)
		if listed := h.devyreHeld().listed(); listed[0]["left_at"] != nil {
			if at.Sub(now) < devyreUnansweredFor {
				t.Fatalf("left after %v", at.Sub(now))
			}
			break
		}
		if at.Sub(now) > devyreUnansweredFor+24*time.Hour {
			t.Fatal("never left")
		}
	}

	// Answered, and nothing proved it ended: left at once.
	asked = devyreRevokesAs(t, claude.RevokeLeft)
	h = devyreHeldFile(t, t.TempDir(), "devyre-test-new", made, "devyre-test-held", made.Add(-24*time.Hour))
	release()
	h.devyreSettleHeld(context.Background(), now)
	if listed := h.devyreHeld().listed(); *asked != 1 || len(listed) != 1 || listed[0]["left_at"] == nil {
		t.Fatalf("asked %d, held %v: want it left", *asked, listed)
	}
}

// The same of the replaced tokens a file keeps to end (a sign-in's here): no answer is asked again,
// never left for it.
func TestDevyreAReplacedTokenIsAskedAgainWhileNoAnswerComes(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	asked := devyreRevokesAs(t, claude.RevokeUnanswered, claude.RevokeEnded)
	authDir := t.TempDir()
	name := devyreCarryFileName()
	manager := devyreLongLivedFile(t, authDir, name, devyreCarryMetadata("devyre-test-old", time.Now().Add(-time.Hour)))
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	now := time.Now()
	record := &coreauth.Auth{ID: name, Provider: "claude", FileName: name, Metadata: devyreCarryMetadata("devyre-test-new", now)}
	h.devyreKeepReplacedTokens(record, name, "devyre-test-new", false, "", now)
	if _, err := manager.Update(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	at := now.Add(devyreReplacedTokenGrace + time.Minute)
	h.devyreSettleReplacedTokens(context.Background(), at)
	cur, _ := manager.GetByID(name)
	kept := devyreReplacedTokensOf(cur)
	if *asked != 1 || len(kept) != 1 || kept[0].Tries != 1 || cur.Metadata[coreauth.MetadataReplacedTokenLeft] != nil {
		t.Fatalf("asked %d, kept %+v: want it kept to ask again, never left", *asked, kept)
	}
	h.devyreSettleReplacedTokens(context.Background(), at.Add(devyreRetryWaits[0]+time.Minute))
	cur, _ = manager.GetByID(name)
	if *asked != 2 || len(devyreReplacedTokensOf(cur)) != 0 || cur.Metadata[coreauth.MetadataReplacedTokenLeft] != nil {
		t.Fatalf("asked %d, kept %+v: want it ended at its second ask", *asked, devyreReplacedTokensOf(cur))
	}
}

// The carry's second attack (finding 4): a token is held for the cloud accounts it was given
// under, which the app releases none of while this computer is in another: given under one
// account, then another, and replaced by a sign-in here, it is held for both.
func TestDevyreAGivenTokenIsHeldForTheAccountsItWasGivenUnder(t *testing.T) {
	devyreSealed(t)
	authDir := t.TempDir()
	name := devyreCarryFileName()
	manager := devyreLongLivedFile(t, authDir, name, devyreCarryMetadata("devyre-test-own", time.Now().Add(-time.Hour)))
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	for _, account := range []string{"acct-a", "acct-a", "acct-b"} {
		if status, _ := devyreCarryCall(t, h.DevyreCarryOut, http.MethodGet, "/v8/management/credentials/carry?for="+account+"&name="+url.QueryEscape(name), nil); status != http.StatusOK {
			t.Fatalf("given: %d", status)
		}
	}
	cur, _ := manager.GetByID(name)
	if accounts := coreauth.CarriedFor(cur); len(accounts) != 2 || accounts[0] != "acct-a" || accounts[1] != "acct-b" {
		t.Fatalf("given for %v, want both accounts once each", accounts)
	}
	record := &coreauth.Auth{ID: name, Provider: "claude", FileName: name, Metadata: devyreCarryMetadata("devyre-test-next", time.Now())}
	h.devyreKeepReplacedTokens(record, name, "devyre-test-next", false, "", time.Now())
	listed := h.devyreHeld().listed()
	if len(listed) != 1 {
		t.Fatalf("held %v, want the given token", listed)
	}
	if accounts, _ := listed[0]["for"].([]string); len(accounts) != 2 || accounts[0] != "acct-a" || accounts[1] != "acct-b" {
		t.Fatalf("held for %v, want both accounts", listed[0]["for"])
	}
	if record.Metadata[coreauth.MetadataCarriedFor] != nil {
		t.Fatal("a sign-in here took the token before's accounts")
	}
}

// The carry's third attack (decision 3, its probe): a removal's own end that got no answer (a
// timed-out request) was said left at once, sending the person to claude.ai. It is held in the
// ledger instead, released, asked again in five minutes and on, the answer "held"; left and said
// so only once no answer came for devyreUnansweredFor.
func TestDevyreARemovalsOwnEndThatGetsNoAnswerIsAskedAgain(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	asked := devyreRevokesAs(t, claude.RevokeUnanswered, claude.RevokeEnded)
	authDir := t.TempDir()
	name := devyreCarryFileName()
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, devyreCarryMetadata("devyre-test-own", time.Now().Add(-time.Hour))))
	h.tokenStore = &memoryAuthStore{}
	for _, query := range []string{"hold_token=1&", ""} {
		*asked = 0
		if query == "" {
			h = NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, devyreLongLivedFile(t, authDir, name, devyreCarryMetadata("devyre-test-own", time.Now().Add(-time.Hour))))
			h.tokenStore = &memoryAuthStore{}
		}
		if answer := devyreRemove(t, h, query); answer["long_lived_token"] != "held" {
			t.Fatalf("%q answered %v, want it held to ask again", query, answer)
		}
		listed := h.devyreHeld().listed()
		if *asked != 1 || len(listed) != 1 || listed[0]["released"] != true || listed[0]["removed"] != true || listed[0]["left_at"] != nil {
			t.Fatalf("%q asked %d, held %v: want it held, released, to ask again", query, *asked, listed)
		}
		h.devyreSettleHeld(context.Background(), time.Now().Add(devyreRetryWaits[0]-time.Minute))
		if *asked != 1 {
			t.Fatalf("%q asked %d times before its wait was over", query, *asked)
		}
		h.devyreSettleHeld(context.Background(), time.Now().Add(devyreRetryWaits[0]+time.Minute))
		if *asked != 2 || len(h.devyreHeld().listed()) != 0 {
			t.Fatalf("%q asked %d, held %v: want it ended at its second ask", query, *asked, h.devyreHeld().listed())
		}
		asked = devyreRevokesAs(t, claude.RevokeUnanswered, claude.RevokeEnded)
	}
}

// The carry's third attack (the owner's "removing an account revokes it everywhere"): a removal
// from every computer ends the tokens held of the account at once, as the app releases each with
// `end`: no grace, nor the tick's wait.
func TestDevyreARemovalFromEveryComputerEndsTheHeldTokenAtOnce(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	made := time.Now().Add(-time.Hour)
	// Held a moment ago, inside the grace a release once due would leave it.
	h := devyreHeldFile(t, t.TempDir(), "devyre-test-new", made, "devyre-test-held", made.Add(-24*time.Hour))
	status, answer := devyreCarryCall(t, h.DevyreCarryRelease, http.MethodPost, "/v8/management/credentials/carry/release",
		map[string]any{"name": devyreCarryFileName(), "made_at": claude.SignedInAtText(made.Add(-24 * time.Hour)), "end": true})
	if status != http.StatusOK || answer["released"] != float64(1) {
		t.Fatalf("%d %v, want it released", status, answer)
	}
	if len(*ended) != 1 || (*ended)[0] != "devyre-test-held" || len(h.devyreHeld().listed()) != 0 {
		t.Fatalf("ended %v, held %v: want the held token ended in the release", *ended, h.devyreHeld().listed())
	}
}

// The carry's third attack (decision 4): a token held for a cloud account this computer left was
// renewed for as long as the app ran. Marked so, it is renewed no more, and at the backstop
// forgotten, never ended: the old account's computers end it. Back in that account, it is an
// entry like any other again, ended at its backstop.
func TestDevyreATokenHeldForAnAccountLeftIsForgottenAtTheBackstop(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	made := time.Now().Add(-time.Hour)
	older := made.Add(-24 * time.Hour)
	mark := func(h *Handler, forget bool, account string) {
		t.Helper()
		status, answer := devyreCarryCall(t, h.DevyreCarryMark, http.MethodPost, "/v8/management/credentials/carry/mark",
			map[string]any{"name": devyreCarryFileName(), "made_at": claude.SignedInAtText(older), "forget": forget, "for": account})
		if status != http.StatusOK || answer["marked"] != float64(1) {
			t.Fatalf("%d %v, want it marked", status, answer)
		}
	}
	h := devyreHeldFile(t, t.TempDir(), "devyre-test-new", made, "devyre-test-held", older)
	mark(h, true, "")
	if listed := h.devyreHeld().listed(); listed[0]["forget"] != true {
		t.Fatalf("held %v, want it said held for an account left", listed)
	}
	h.devyreSettleHeld(context.Background(), time.Now().Add(devyreReplacedHeldFor+time.Hour))
	if len(*ended) != 0 || len(h.devyreHeld().listed()) != 0 {
		t.Fatalf("ended %v, held %v: want it forgotten at its backstop, never ended", *ended, h.devyreHeld().listed())
	}

	// Back in the account before the backstop: ended at it, as any other; held for no account in
	// particular (a fork before `for`), it is held for the one the app is in from now.
	h = devyreHeldFile(t, t.TempDir(), "devyre-test-new", made, "devyre-test-held", older)
	mark(h, true, "")
	mark(h, false, "acct-a")
	if accounts, _ := h.devyreHeld().listed()[0]["for"].([]string); len(accounts) != 1 || accounts[0] != "acct-a" {
		t.Fatalf("held for %v, want the account the app is in", h.devyreHeld().listed()[0]["for"])
	}
	h.devyreSettleHeld(context.Background(), time.Now().Add(devyreReplacedHeldFor+time.Hour))
	if len(*ended) != 1 || (*ended)[0] != "devyre-test-held" {
		t.Fatalf("ended %v, want it ended at its backstop", *ended)
	}
}

// The carry's third attack (a nit): with a ledger that could not be read, a removal here of a file
// whose token another computer may serve with failed with a 500. It goes through: the token waits
// beside the ledger, unended, and is held in it once it reads.
func TestDevyreAnUnreadableLedgerFailsNoRemoval(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	authDir := t.TempDir()
	name := devyreCarryFileName()
	metadata := devyreCarryMetadata("devyre-test-given", time.Now().Add(-time.Hour))
	metadata[coreauth.MetadataCarriedOut] = true
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, metadata))
	h.tokenStore = &memoryAuthStore{}
	ledger := filepath.Join(authDir, devyreHeldTokensFile)
	// Read a moment ago and failed (a scan holding the file, another key): still unreadable.
	if err := os.Mkdir(ledger, 0o700); err != nil {
		t.Fatal(err)
	}
	if answer := devyreRemove(t, h, "hold_token=1&"); answer["long_lived_token"] != "held" {
		t.Fatalf("answered %v, want the token held", answer)
	}
	if len(*ended) != 0 || len(h.devyreHeld().listed()) != 0 {
		t.Fatalf("ended %v, listed %v: want it waiting, unended and unlisted", *ended, h.devyreHeld().listed())
	}
	if _, err := os.Stat(filepath.Join(authDir, devyreHeldPendingFile)); err != nil {
		t.Fatalf("nothing waits for the ledger: %v", err)
	}
	// The ledger reads again: the token is held in it.
	if err := os.Remove(ledger); err != nil {
		t.Fatal(err)
	}
	h.devyreState().held.readAt = time.Now().Add(-devyreHeldReadAgain)
	listed := h.devyreHeld().listed()
	if len(listed) != 1 || listed[0]["removed"] != true || listed[0]["released"] != nil {
		t.Fatalf("held %v, want the token held for the other computers", listed)
	}
	if _, err := os.Stat(filepath.Join(authDir, devyreHeldPendingFile)); !os.IsNotExist(err) {
		t.Fatalf("the pending file stays: %v", err)
	}
}

// The carry's third attack (a nit): a replaced token another computer may serve with, which the
// ledger could not name (its making unknown), was ended at the backstop whether or not the token
// that replaced it ever served. It waits for that one to serve here.
func TestDevyreAReplacedTokenTheLedgerCannotNameWaitsForItsReplacementToServe(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	authDir := t.TempDir()
	name := devyreCarryFileName()
	before := devyreCarryMetadata("devyre-test-old", time.Now().Add(-time.Hour))
	before[coreauth.MetadataCarriedOut] = true
	delete(before, coreauth.MetadataSignedInAt)
	delete(before, "last_refresh")
	manager := devyreLongLivedFile(t, authDir, name, before)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	now := time.Now()
	record := &coreauth.Auth{ID: name, Provider: "claude", FileName: name, Metadata: devyreCarryMetadata("devyre-test-new", now)}
	h.devyreKeepReplacedTokens(record, name, "devyre-test-new", false, "", now)
	if _, err := manager.Update(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	if kept := devyreReplacedTokensOf(record); len(kept) != 1 || !kept[0].Waits {
		t.Fatalf("kept %+v, want the old token kept in the file, waiting", kept)
	}
	h.devyreSettleReplacedTokens(context.Background(), now.Add(devyreReplacedHeldFor+time.Hour))
	if cur, _ := manager.GetByID(name); len(*ended) != 0 || len(devyreReplacedTokensOf(cur)) != 1 {
		t.Fatalf("ended %v at the backstop, though the new token never served here", *ended)
	}
}

// The carry's third attack (the M1 residual): a carried token that passed its check and then ended
// before it ever served left the account signed out on every computer, the working tokens idle in
// the ledgers. The app asks for the token it replaced back, which goes back into the file as it
// was, out of the ledger; never while the carried token has not ended.
func TestDevyreTheTokenACarriedOneReplacedGoesBackOnceThatOneEnded(t *testing.T) {
	devyreSealed(t)
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	authDir := t.TempDir()
	name := devyreCarryFileName()
	made := time.Now().Add(-2 * time.Hour)
	mine := devyreCarryMetadata("devyre-test-mine", made)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, mine))
	store := &memoryAuthStore{}
	h.tokenStore = store
	theirs := made.Add(time.Hour)
	if status, answer := devyreCarryInto(t, h, store, "devyre-test-theirs", theirs, "acct-a"); answer["status"] != "carried" {
		t.Fatalf("%d %v, want the newer token carried", status, answer)
	}
	restore := func() (int, map[string]any) {
		return devyreCarryCall(t, h.DevyreCarryRestore, http.MethodPost, "/v8/management/credentials/carry/restore",
			map[string]any{"name": name, "made_at": claude.SignedInAtText(made), "digest": coreauth.CarriedTokenDigest("devyre-test-mine")})
	}
	if status, answer := restore(); status != http.StatusConflict || answer["error"] != "not_ended" {
		t.Fatalf("%d %v, want nothing put back while the carried token serves", status, answer)
	}
	// As the router lists the carried file (the store here keeps what a save makes of it alone).
	carried := devyreCarryMetadata("devyre-test-theirs", theirs)
	carried[coreauth.MetadataCarriedIn] = true
	if _, err := h.authManager.Update(context.Background(), &coreauth.Auth{ID: name, Provider: "claude", FileName: name,
		Metadata: carried, Attributes: map[string]string{"path": filepath.Join(authDir, name)}}); err != nil {
		t.Fatal(err)
	}
	if status, answer := restore(); status != http.StatusConflict || answer["error"] != "not_ended" {
		t.Fatalf("%d %v, want nothing put back while the carried token serves", status, answer)
	}
	if _, err := h.authManager.DevyreEndCarried(context.Background(), name, theirs, tokenrefresh.KindRevoked, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	status, answer := restore()
	if status != http.StatusOK || answer["status"] != "restored" {
		t.Fatalf("%d %v, want the token before put back", status, answer)
	}
	saved := store.items[name]
	storage, _ := saved.Storage.(*claude.ClaudeTokenStorage)
	if storage == nil || storage.AccessToken != "devyre-test-mine" || storage.SignedInAt != claude.SignedInAtText(made) ||
		storage.CarriedIn || len(storage.CarriedFor) != 0 || coreauth.CarriedIn(saved) {
		t.Fatalf("kept %+v, want the own token back as it was", storage)
	}
	if listed := h.devyreHeld().listed(); len(listed) != 0 || len(*ended) != 0 {
		t.Fatalf("held %v, ended %v: want it out of the ledger, nothing ended", listed, *ended)
	}
	if status, _ := restore(); status != http.StatusConflict && status != http.StatusNotFound {
		t.Fatalf("put back twice: %d", status)
	}
}

// The carry's fourth attack, minor 2: a ledger sealed with a key the router no longer has (a
// keychain reset) never read again, and every hold after it waited in the pending file for good:
// never listed, released or ended. It is set aside as a damaged one is, and a new ledger begun from
// what waited; one sealed while the router runs with no key at all waits for the key.
func TestDevyreALedgerSealedWithAnotherKeyIsSetAside(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	devyreEndings(t)
	if err := authseal.SetKey(bytes.Repeat([]byte{7}, authseal.KeySize)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authseal.SetKey(nil) })
	authDir := t.TempDir()
	made := time.Now().Add(-time.Hour)
	if first := devyreHeldFile(t, authDir, "devyre-test-new", made, "devyre-test-old", made.Add(-24*time.Hour)); len(first.devyreHeld().listed()) != 1 {
		t.Fatal("not held")
	}
	// No key at all (a router run without its supervisor): the ledger waits for it.
	if err := authseal.SetKey(nil); err != nil {
		t.Fatal(err)
	}
	keyless := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	if listed := keyless.devyreHeld().listed(); len(listed) != 0 || !keyless.devyreState().held.unreadable {
		t.Fatalf("listed %v: want the ledger left for the key", listed)
	}
	if _, err := os.Stat(filepath.Join(authDir, devyreHeldTokensFile)); err != nil {
		t.Fatalf("the ledger was moved while the router had no key: %v", err)
	}
	// Another key (a keychain reset): set aside, and a removal's hold is in the new ledger.
	if err := authseal.SetKey(bytes.Repeat([]byte{9}, authseal.KeySize)); err != nil {
		t.Fatal(err)
	}
	name := devyreCarryFileName()
	shared := devyreCarryMetadata("devyre-test-shared", made)
	shared[coreauth.MetadataCarriedOut] = true
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, devyreLongLivedFile(t, authDir, name, shared))
	h.tokenStore = &memoryAuthStore{}
	if answer := devyreRemove(t, h, "hold_token=1&"); answer["long_lived_token"] != "held" {
		t.Fatalf("answered %v, want the token held", answer)
	}
	listed := h.devyreHeld().listed()
	if len(listed) != 1 || listed[0]["removed"] != true {
		t.Fatalf("held %v, want the removal's token in a new ledger", listed)
	}
	asides, _ := filepath.Glob(filepath.Join(authDir, devyreHeldTokensFile+".damaged-*"))
	if len(asides) != 1 {
		t.Fatalf("set aside %v, want the old ledger kept beside it", asides)
	}
	if _, err := os.Stat(filepath.Join(authDir, devyreHeldPendingFile)); !os.IsNotExist(err) {
		t.Fatalf("a hold waits in the pending file: %v", err)
	}
	// A release reaches it.
	status, answer := devyreCarryCall(t, h.DevyreCarryRelease, http.MethodPost, "/v8/management/credentials/carry/release",
		map[string]any{"name": name, "made_at": claude.SignedInAtText(made), "end": true})
	if status != http.StatusOK || answer["released"] != float64(1) {
		t.Fatalf("%d %v, want it released", status, answer)
	}
}

// The carry's fourth attack: a token of this computer's own, never shared (neither carried in nor
// given out), held for an account this computer then left, was forgotten at the backstop, never
// ended: no other computer holds it, so none would ever end it. Marked so, it is released to end
// once due; one shared is forgotten, as before.
func TestDevyreAForgottenTokenNeverSharedIsEnded(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	ended := devyreEndings(t)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, nil)
	made := time.Now().Add(-48 * time.Hour)
	now := time.Now()
	ledger := h.devyreHeld()
	held := func(token string, madeAt time.Time, carriedIn bool) devyreHeldToken {
		return devyreHeldToken{Name: devyreCarryFileName(), AccessToken: token, MadeAt: claude.SignedInAtText(madeAt),
			HeldAt: now.UTC().Format(time.RFC3339), DueAt: now.Add(devyreReplacedHeldFor).UTC().Format(time.RFC3339),
			For: []string{"acct-1"}, CarriedIn: carriedIn}
	}
	if !ledger.hold(held("devyre-test-own", made, false), held("devyre-test-carried", made.Add(time.Hour), true)) {
		t.Fatal("not held")
	}
	for _, at := range []time.Time{made, made.Add(time.Hour)} {
		if n, err := ledger.mark(devyreCarryFileName(), at, "", true, ""); err != nil || n != 1 {
			t.Fatalf("mark %d %v", n, err)
		}
	}
	h.devyreSettleHeld(context.Background(), now.Add(devyreReplacedTokenGrace+time.Minute))
	if len(*ended) != 1 || (*ended)[0] != "devyre-test-own" {
		t.Fatalf("ended %v, want the own token ended once due", *ended)
	}
	h.devyreSettleHeld(context.Background(), now.Add(devyreReplacedHeldFor+time.Hour))
	if len(*ended) != 1 || len(ledger.listed()) != 0 {
		t.Fatalf("ended %v, held %v: want the carried one forgotten at the backstop, never ended", *ended, ledger.listed())
	}
}

// The carry's fourth attack (a nit): the ledger gave a token held for an account this computer
// left back into its file as readily as any; only the app kept it from asking. It refuses.
func TestDevyreATokenHeldForAnAccountLeftIsNeverPutBack(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, nil)
	made := time.Now().Add(-48 * time.Hour)
	ledger := h.devyreHeld()
	ledger.hold(devyreHeldToken{Name: devyreCarryFileName(), AccessToken: "devyre-test-forget",
		MadeAt: claude.SignedInAtText(made), HeldAt: time.Now().UTC().Format(time.RFC3339),
		DueAt: time.Now().Add(devyreReplacedHeldFor).UTC().Format(time.RFC3339), For: []string{"acct-1"}, Forget: true})
	if _, ok := ledger.take(devyreCarryFileName(), made, ""); ok {
		t.Fatal("a token held for an account this computer left was taken to be put back")
	}
	if len(ledger.listed()) != 1 {
		t.Fatalf("held %v, want it held still", ledger.listed())
	}
}
