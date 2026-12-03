package management

import (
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
	devyreRevokeLongLived = func(_ context.Context, _ *Handler, token *devyreLongLivedToken) bool {
		ended = append(ended, token.accessToken)
		return true
	}
	t.Cleanup(func() { devyreRevokeLongLived = previous })
	return &ended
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
	h.devyreKeepReplacedTokens(record, name, token, now)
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
// ledger holds for a computer away that still serves with it; a removal from every computer does.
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

	// From every computer: the held one goes too.
	*ended = nil
	h = devyreHeldFile(t, t.TempDir(), "devyre-test-new", made, "devyre-test-held", made.Add(-24*time.Hour))
	if answer := devyreRemove(t, h, "end_held=1&"); answer["long_lived_token"] != "ended" {
		t.Fatalf("answered %v, want every token ended", answer)
	}
	if len(*ended) != 2 || (*ended)[0] != "devyre-test-new" || (*ended)[1] != "devyre-test-held" {
		t.Fatalf("ended %v, want the file's token and the held one", *ended)
	}
	if listed := h.devyreHeld().listed(); len(listed) != 0 {
		t.Fatalf("still held %v", listed)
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

// m2: a removal that keeps the token (this computer leaves the account) lets no token go unended:
// the replaced ones the file kept to end are ended from the ledger once due, and the ones held for
// the other computers stay held.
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
	devyreSetReplacedTokens(updated.Metadata, []devyreReplacedToken{{
		AccessToken: "devyre-test-due", DueAt: time.Now().Add(devyreReplacedTokenGrace).UTC().Format(time.RFC3339),
	}})
	if _, err := h.authManager.Update(context.Background(), updated); err != nil {
		t.Fatal(err)
	}
	if answer := devyreRemove(t, h, "keep_token=1&"); answer["long_lived_token"] != "kept" || len(*ended) != 0 {
		t.Fatalf("answered %v after ending %v, want the token kept and nothing ended now", answer, *ended)
	}
	if _, still := h.authManager.GetByID(name); still {
		t.Fatal("still held")
	}
	h.devyreSettleReplacedTokens(context.Background(), time.Now().Add(devyreReplacedTokenGrace+time.Minute))
	if len(*ended) != 1 || (*ended)[0] != "devyre-test-due" {
		t.Fatalf("ended %v, want the token the file kept to end, once due", *ended)
	}
	if listed := h.devyreHeld().listed(); len(listed) != 1 || listed[0]["made_at"] != claude.SignedInAtText(made.Add(-24*time.Hour)) {
		t.Fatalf("held %v, want the token held for the other computers still held", listed)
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
// gave it), one no answer checked waits (`unchecked`); the token here is kept either way. Where the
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
	checks := devyreCarryChecks(t, http.StatusUnauthorized, false, tokenrefresh.KindRevoked)
	store, status, answer := carryTo(t, devyreCarryMetadata("devyre-test-working", made))
	if status != http.StatusConflict || answer["error"] != "revoked" || len(store.items) != 0 || *checks != 1 {
		t.Fatalf("a revoked token: %d %v, %d kept after %d checks: want it refused, the working one kept", status, answer, len(store.items), *checks)
	}
	devyreCarryChecks(t, 0, false, "")
	store, status, answer = carryTo(t, devyreCarryMetadata("devyre-test-working", made))
	if status != http.StatusServiceUnavailable || answer["error"] != "unchecked" || len(store.items) != 0 {
		t.Fatalf("no answer: %d %v, want it asked again later", status, answer)
	}
	// Claude's refusal for the account's terms is the account's: the token works.
	devyreCarryChecks(t, http.StatusForbidden, true, "")
	if _, status, answer = carryTo(t, devyreCarryMetadata("devyre-test-working", made)); status != http.StatusOK || answer["status"] != "carried" {
		t.Fatalf("terms: %d %v, want it taken", status, answer)
	}
	// Ended here: taken unasked.
	checks = devyreCarryChecks(t, http.StatusUnauthorized, false, tokenrefresh.KindRevoked)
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
		h.devyreKeepReplacedTokens(record, name, "devyre-test-next", time.Now())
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
	h.devyreKeepReplacedTokens(record, name, "devyre-test-next", time.Now())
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
	if released, err := h.devyreHeld().release(devyreCarryFileName(), made.Add(-time.Hour), "", true, later); err != nil || released != 1 {
		t.Fatalf("renewed %d: %v", released, err)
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
