package management

// devyre: a long-lived Claude token carried to the account's other computers (devyre/README.md, "A
// long-lived token on every computer"). Such a token has nothing to refresh, so one token can serve
// every computer of the person's account, and a computer joining it needs no consent of its own. The
// supervising app asks the router that holds one for it (GET credentials/carry), passes it end to
// end over the account's own links, and hands it to each other computer's router (POST
// credentials/carry), which keeps it as its own sign-in keeps one: the same file name, made from the
// account's identity and address (claude.CredentialFileName), sealed as every token file is. Never
// anything else: a sign-in that renews (a four-week one, Claude's refused long life, any ChatGPT
// sign-in) has a refresh token two computers must never spend both, and is never given out.
//
// The newer sign-in wins on every computer, a token's name among them being when it was made
// (coreauth.LongLivedMadeAt), two made at the same time told apart by their digests
// (coreauth.CarriedTokenNewer): a router takes a carried token where it lacks the account, where
// its own sign-in of it renews or ended, and where its own long-lived token is older; it keeps its
// own where that is newer. Before a carried token replaces a sign-in that serves here, it is asked
// once whether the API takes it (a count of a message's tokens: no inference), and only a 200
// proves it does; one the API ended is refused (409 `revoked` or `ended`), and the app tells the
// computer that gave it, whose copy ends too. Every token a carried one replaces, and a token that
// may serve on another computer (carried here, or given out from here) that a newer one replaces,
// or whose account is removed here alone, is held in the ledger (devyre_held_tokens.go), which
// outlives its file, tagged with the cloud accounts it was shared under (`for`), until the app
// says no computer of the account serves with it any more and the token that replaced it served
// here (POST credentials/carry/release), then ended at Anthropic as every replaced token is; held
// 30 days at most, the backstop for an app that never says. The listing says when the token each
// credential holds last served here (`served_at`), which the app waits for before it releases the
// token it replaced. What one router finds of the token, the app tells the
// others (POST credentials/carry/refused): the API ended it (revoked on claude.ai, or past its
// end), or Claude refuses its account until the updated terms are accepted. Only a router whose
// token files are sealed at rest (`-auth-files-key-stdin`) gives a token out or takes one (409
// `not_sealed`), as its listing says (`auth_files_sealed`). No token is ever logged; each line
// names the credential by its index alone.

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/tokenrefresh"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authseal"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// devyreReplacedHeldFor is the most a replaced long-lived token is held for the account's other
// computers before it is ended anyway: as long as Anvil keeps another computer's word of what it
// holds, past which a computer away no longer counts.
const devyreReplacedHeldFor = 30 * 24 * time.Hour

// devyreCarriedToken is a long-lived Claude token as the computers carry it: what its token file
// needs and nothing of this computer's own (its device identity, its state, a refusal it met).
type devyreCarriedToken struct {
	Name             string         `json:"name"`
	MadeAt           string         `json:"made_at"`
	AccessToken      string         `json:"access_token"`
	RevocationToken  string         `json:"revocation_token,omitempty"`
	Expire           string         `json:"expired"`
	EndsAt           string         `json:"ends_at"`
	Scope            string         `json:"scope"`
	Email            string         `json:"email"`
	AccountUUID      string         `json:"account_uuid"`
	OrganizationUUID string         `json:"organization_uuid,omitempty"`
	OrganizationName string         `json:"organization_name,omitempty"`
	ProfilePlan      map[string]any `json:"profile_plan,omitempty"`
}

// devyreCarryable reports whether auth is a long-lived Claude token another computer may take: one
// with nothing to refresh, whose sign-in has not ended and whose token still serves.
func devyreCarryable(auth *coreauth.Auth, now time.Time) bool {
	if !coreauth.LongLived(auth) || coreauth.SignInStatusOf(auth).State == coreauth.SignInEnded {
		return false
	}
	if _, ok := coreauth.LongLivedMadeAt(auth); !ok {
		return false
	}
	expires, ok := auth.AccessTokenExpirationTime()
	return ok && expires.After(now)
}

// DevyreCarryOut handles GET /v8/management/credentials/carry?name=&for=: the long-lived Claude
// token the credential holds, as the account's other computers take it (devyreCarriedToken),
// marked given out under the cloud account `for`. 404 for no such credential, 409 `not_carried`
// for one that is no long-lived token that serves.
func (h *Handler) DevyreCarryOut(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	// Only a router whose token files are sealed at rest gives one out or takes one: a token
	// carried here is kept as sealed as the computer it came from keeps it.
	if !authseal.Enabled() {
		c.JSON(http.StatusConflict, gin.H{"error": "not_sealed"})
		return
	}
	name := strings.TrimSpace(c.Query("name"))
	auth := h.findAuthForDelete(name)
	if name == "" || auth == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "auth credential not found"})
		return
	}
	now := time.Now()
	if !devyreCarryable(auth, now) {
		c.JSON(http.StatusConflict, gin.H{"error": "not_carried"})
		return
	}
	text := func(key string) string {
		value, _ := auth.Metadata[key].(string)
		return strings.TrimSpace(value)
	}
	madeAt, _ := coreauth.LongLivedMadeAt(auth)
	ends, _ := coreauth.SignInEndsAt(auth)
	expires, _ := auth.AccessTokenExpirationTime()
	carried := devyreCarriedToken{
		Name:             auth.FileName,
		MadeAt:           claude.SignedInAtText(madeAt),
		AccessToken:      text("access_token"),
		RevocationToken:  text(coreauth.MetadataRevocationToken),
		Expire:           expires.UTC().Format(time.RFC3339),
		EndsAt:           tokenrefresh.FormatEnd(ends),
		Scope:            text("scope"),
		Email:            text("email"),
		AccountUUID:      text("account_uuid"),
		OrganizationUUID: text("organization_uuid"),
		OrganizationName: text("organization_name"),
	}
	if carried.Name == "" {
		carried.Name = auth.ID
	}
	if plan, ok := auth.Metadata["profile_plan"].(map[string]any); ok && len(plan) > 0 {
		carried.ProfilePlan = plan
	}
	// Given out, it may serve there: held for that computer once a newer one replaces it here, or
	// its account is removed here alone, never ended then (devyre_held_tokens.go), and held for the
	// cloud account it was given under (`for`). Kept before the token leaves.
	accounts := coreauth.WithCarriedFor(coreauth.CarriedFor(auth), c.Query("for"))
	if !coreauth.CarriedOut(auth) || len(accounts) != len(coreauth.CarriedFor(auth)) {
		updated := auth.Clone()
		metadata := make(map[string]any, len(updated.Metadata)+2)
		for key, value := range updated.Metadata {
			metadata[key] = value
		}
		metadata[coreauth.MetadataCarriedOut] = true
		if len(accounts) > 0 {
			metadata[coreauth.MetadataCarriedFor] = accounts
		}
		updated.Metadata = metadata
		if _, errUpdate := h.authManager.Update(c.Request.Context(), updated); errUpdate != nil {
			log.WithField("auth_index", auth.SignInIndex()).Warnf("claude long-lived token: could not note it given out: %v", errUpdate)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to note the token given out"})
			return
		}
	}
	log.WithField("auth_index", auth.SignInIndex()).Info("claude long-lived token: given to carry to another computer of the account")
	c.JSON(http.StatusOK, gin.H{"carry": carried})
}

// devyreCarryInRequest is the body of POST /v8/management/credentials/carry.
type devyreCarryInRequest struct {
	Carry *devyreCarriedToken `json:"carry"`
	// For is the cloud account it is carried under (coreauth.MetadataCarriedFor).
	For string `json:"for,omitempty"`
}

// devyreCheckCarriedToken asks the API once whether it takes a carried token
// (devyreAskCarriedToken). Tests replace it, so that none reaches Anthropic.
var devyreCheckCarriedToken = devyreAskCarriedToken

// devyreAskCarriedToken asks the API once whether it takes a carried token (claude
// CheckLongLivedToken), on a model account lists (the credential it would replace: claude
// CountingFor): its status, of which only a 200 proves it works, and how it ended where it did.
func devyreAskCarriedToken(ctx context.Context, h *Handler, account, proxyURL, token string) (int, tokenrefresh.Kind) {
	service := claude.NewClaudeAuthWithProxyURL(h.cfg, proxyURL).CountingFor(account)
	return service.CheckLongLivedToken(ctx, token)
}

// DevyreCarryIn handles POST /v8/management/credentials/carry: a long-lived Claude token another
// computer of the account made, kept here as this router's own sign-in keeps one, under the file
// name its identity and address make (whatever name was given; one that differs is refused), a
// legacy file of the same account replaced as a sign-in replaces it. Answers `status` "carried"
// (kept), "held" (this very token was here already), or 409 `newer_held` (this computer holds a
// newer long-lived sign-in of the account, kept: coreauth.CarriedTokenNewer). Before it replaces a
// sign-in here that serves, the API is asked once whether it takes the carried token (the attack
// on the carry's first round, M1: a newest token turned off where it was made, and revoked there
// unseen, replaced the working ones everywhere): 409 `revoked` or `ended` where the API ended it,
// 503 `unchecked` where no 200 proved it works (asked again later: the carry's second attack, a
// 429 read as working). 400 for anything that is no long-lived token's. The file is marked carried
// in (coreauth.MetadataCarriedIn) under the cloud account `for`, keeps this computer's own device
// identity and whether the person turned the account off here, and the long-lived token it
// replaces is held in the ledger until the carried one served here (devyreKeepReplacedTokens).
func (h *Handler) DevyreCarryIn(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	if !authseal.Enabled() {
		c.JSON(http.StatusConflict, gin.H{"error": "not_sealed"})
		return
	}
	var body devyreCarryInRequest
	if errBind := c.ShouldBindJSON(&body); errBind != nil || body.Carry == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid carried token"})
		return
	}
	carried := *body.Carry
	now := time.Now()
	madeAt, fileName, problem := devyreCheckCarried(carried, now)
	if problem != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": problem})
		return
	}
	existing, _ := h.authManager.GetByID(fileName)
	serves := existing != nil && coreauth.SignInStatusOf(existing).State != coreauth.SignInEnded
	if existing != nil && coreauth.LongLived(existing) {
		held, ok := coreauth.LongLivedMadeAt(existing)
		heldToken, _ := existing.Metadata["access_token"].(string)
		heldToken = strings.TrimSpace(heldToken)
		switch {
		case heldToken == carried.AccessToken:
			c.JSON(http.StatusOK, gin.H{"status": "held", "name": fileName})
			return
		case ok && serves && coreauth.CarriedTokenNewer(held, coreauth.CarriedTokenDigest(heldToken), madeAt, coreauth.CarriedTokenDigest(carried.AccessToken)):
			c.JSON(http.StatusConflict, gin.H{"error": "newer_held", "name": fileName})
			return
		}
	}
	if serves {
		status, ended := devyreCheckCarriedToken(c.Request.Context(), h, existing.ID, existing.ProxyURL, carried.AccessToken)
		index := existing.SignInIndex()
		switch {
		case ended != "":
			log.WithFields(log.Fields{"auth_index": index, "status": status, "reason": string(ended)}).
				Info("claude long-lived token: a token another computer carried has ended; the one here is kept")
			c.JSON(http.StatusConflict, gin.H{"error": string(ended), "name": fileName})
			return
		// Only a 200 proves it works: a 429, a 408, a 5xx, a refusal of the account for its terms
		// or no answer is asked again later, never a swap (the carry's second attack).
		case status != http.StatusOK:
			log.WithFields(log.Fields{"auth_index": index, "status": status}).
				Info("claude long-lived token: a token another computer carried could not be checked; the one here is kept")
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unchecked", "name": fileName})
			return
		}
	}
	deviceIDs := []string(nil)
	if existing != nil {
		deviceIDs = claude.NormalizeDeviceIDPool(claude.ReadDeviceIDPool(&existing.Metadata))
	}
	if len(deviceIDs) == 0 {
		fresh, errDevice := claude.GenerateDeviceIDPool()
		if errDevice != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to make a device identity"})
			return
		}
		deviceIDs = fresh
	}
	storage := &claude.ClaudeTokenStorage{
		AccessToken:           carried.AccessToken,
		LastRefresh:           carried.MadeAt,
		Email:                 strings.TrimSpace(carried.Email),
		AccountUUID:           strings.TrimSpace(carried.AccountUUID),
		OrganizationUUID:      strings.TrimSpace(carried.OrganizationUUID),
		OrganizationName:      strings.TrimSpace(carried.OrganizationName),
		DeviceIDs:             deviceIDs,
		Expire:                carried.Expire,
		RefreshTokenExpiresAt: carried.EndsAt,
		Scope:                 carried.Scope,
		SetupToken:            true,
		RevocationToken:       strings.TrimSpace(carried.RevocationToken),
		ProfilePlan:           carried.ProfilePlan,
		SignedInAt:            carried.MadeAt,
		CarriedIn:             true,
		CarriedFor:            coreauth.WithCarriedFor(nil, body.For),
	}
	metadata := map[string]any{"email": storage.Email, "account_uuid": storage.AccountUUID, coreauth.MetadataCarriedIn: true}
	if len(storage.CarriedFor) > 0 {
		metadata[coreauth.MetadataCarriedFor] = append([]string(nil), storage.CarriedFor...)
	}
	if storage.OrganizationUUID != "" {
		metadata["organization_uuid"] = storage.OrganizationUUID
	}
	if storage.OrganizationName != "" {
		metadata["organization_name"] = storage.OrganizationName
	}
	metadata[claude.ClaudeDeviceIDsMetadataKey] = append([]string(nil), deviceIDs...)
	record := &coreauth.Auth{
		ID:       fileName,
		Provider: "claude",
		FileName: fileName,
		Storage:  storage,
		Metadata: metadata,
	}
	h.devyreKeepReplacedTokens(record, fileName, carried.AccessToken, true, body.For, now)
	if _, errSave := h.saveTokenRecord(c.Request.Context(), record); errSave != nil {
		log.Warnf("claude long-lived token: a carried token could not be kept: %v", errSave)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save the carried token"})
		return
	}
	index := ""
	if existing != nil {
		index = existing.SignInIndex()
	}
	log.WithFields(log.Fields{"auth_index": index, "replaced": existing != nil}).
		Info("claude long-lived token: a token another computer of the account made is kept here")
	c.JSON(http.StatusOK, gin.H{"status": "carried", "name": fileName})
}

// devyreCheckCarried reads a carried token: when it was made and the file name its identity and
// address make, or why it is refused (a name it gave that differs, no account, a scope that is not
// inference alone, a token run out or a sign-in ended).
func devyreCheckCarried(carried devyreCarriedToken, now time.Time) (time.Time, string, string) {
	madeAt, errMade := time.Parse(time.RFC3339Nano, strings.TrimSpace(carried.MadeAt))
	if errMade != nil || madeAt.After(now.Add(24*time.Hour)) {
		return time.Time{}, "", "invalid made_at"
	}
	if strings.TrimSpace(carried.AccessToken) == "" || strings.ContainsAny(carried.AccessToken, " \t\r\n") {
		return time.Time{}, "", "invalid token"
	}
	email, account := strings.TrimSpace(carried.Email), strings.TrimSpace(carried.AccountUUID)
	if email == "" || account == "" {
		return time.Time{}, "", "the token names no account"
	}
	scopes := strings.ToLower(carried.Scope)
	if strings.TrimSpace(scopes) == "" || strings.Contains(scopes, "user:profile") || strings.Contains(scopes, "user:office") {
		return time.Time{}, "", "only an inference-only token is carried"
	}
	expires, errExpire := time.Parse(time.RFC3339, strings.TrimSpace(carried.Expire))
	ends, okEnds := tokenrefresh.ParseEnd(carried.EndsAt)
	if errExpire != nil || !expires.After(now) || !okEnds || !ends.After(now) {
		return time.Time{}, "", "the token no longer serves"
	}
	fileName := claude.CredentialFileName(email, carried.OrganizationUUID, account)
	if given := strings.TrimSpace(carried.Name); given != "" && !strings.EqualFold(given, fileName) {
		return time.Time{}, "", "the name is not the account's"
	}
	return madeAt, fileName, ""
}

// devyreCarryNamed is a body naming a credential and its long-lived token by when it was made,
// and its digest where the app knows it (coreauth.CarriedTokenDigest): two tokens made at the same
// time are told apart by it.
type devyreCarryNamed struct {
	Name   string `json:"name"`
	MadeAt string `json:"made_at"`
	Digest string `json:"digest,omitempty"`
}

// devyreCarryReleaseRequest is the body of POST /v8/management/credentials/carry/release.
type devyreCarryReleaseRequest struct {
	devyreCarryNamed
	// Renew: another computer of the account serves with the token: held devyreReplacedHeldFor from
	// now, its backstop put off.
	Renew bool `json:"renew,omitempty"`
	// End: the person removed its account from every computer: ended at once (a router before it
	// takes it as a release, ended once due).
	End bool `json:"end,omitempty"`
}

// DevyreCarryRelease handles POST /v8/management/credentials/carry/release: a long-lived token this
// router holds for the account's other computers (made at made_at, of the credential named, which
// may be gone), held as a newer one replaced it or as its account was removed here alone, serves on
// none of them any more. It is ended once due, at the quota observer's next tick: a replaced one
// once ten minutes from its replacement have passed (requests sent with it here finish first).
// With `renew`, another computer of the account still serves with it: held 30 days from now, its
// backstop put off, so no computer is signed out by the backstop while it serves with the token.
// With `end`, the person removed its account from every computer: it is ended now, as the removal
// ended the file's token (the carry's third attack: the owner's "removing an account revokes it
// everywhere"), asked again later where no answer came. Each is held for the account this computer
// is in (DevyreCarryMark's `forget` no more). Answers `released`, how many were released or renewed.
func (h *Handler) DevyreCarryRelease(c *gin.Context) {
	if h == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	var body devyreCarryReleaseRequest
	if errBind := c.ShouldBindJSON(&body); errBind != nil || strings.TrimSpace(body.Name) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid release"})
		return
	}
	madeAt, errMade := time.Parse(time.RFC3339Nano, strings.TrimSpace(body.MadeAt))
	if errMade != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid made_at"})
		return
	}
	how := devyreReleaseOnceDue
	switch {
	case body.End:
		how = devyreReleaseEnd
	case body.Renew:
		how = devyreReleaseRenew
	}
	ledger := h.devyreHeld()
	if how == devyreReleaseEnd {
		// Never asked to end beside the tick's own ask.
		ledger.settling.Lock()
		defer ledger.settling.Unlock()
	}
	now := time.Now()
	released, errRelease := ledger.release(strings.TrimSpace(body.Name), madeAt, strings.TrimSpace(body.Digest), how, now)
	if errRelease != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to keep the release"})
		return
	}
	switch {
	case len(released) > 0 && how == devyreReleaseRenew:
		log.WithField("renewed", len(released)).
			Debug("claude long-lived token: a token held for the account's other computers still serves on one; held on")
	case len(released) > 0 && how == devyreReleaseEnd:
		log.WithField("released", len(released)).
			Info("claude long-lived token: a token held for the account's other computers is ended: its account was removed from every computer")
		h.devyreEndHeld(c.Request.Context(), ledger, released, now)
	case len(released) > 0:
		log.WithField("released", len(released)).
			Info("claude long-lived token: a token held for the account's other computers serves on none of them any more; ended once due")
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok", "released": len(released)})
}

// devyreCarryMarkRequest is the body of POST /v8/management/credentials/carry/mark.
type devyreCarryMarkRequest struct {
	devyreCarryNamed
	// Forget: held for a cloud account this computer left; false: held for the one it is in.
	Forget bool `json:"forget"`
	// For is the cloud account this computer is in, for a token held for none in particular.
	For string `json:"for,omitempty"`
}

// DevyreCarryMark handles POST /v8/management/credentials/carry/mark: which cloud account a
// long-lived token this router holds (made at made_at, of the credential named) is held for. With
// `forget`, one this computer left: the app renews it no more, and at its backstop it is forgotten,
// never ended, its token let go of, as the old account's computers that hold it end it themselves
// (the carry's third attack, decision 4: renewed for as long as the app ran, it lived on). Without,
// this computer is in that account: an entry like any other, and one held for no account in
// particular (a fork before `for`) is held for `for` from now (its third attack, a nit). A router
// before it answers 404, and keeps the entry as it was. Answers `marked`, how many changed.
func (h *Handler) DevyreCarryMark(c *gin.Context) {
	if h == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	var body devyreCarryMarkRequest
	if errBind := c.ShouldBindJSON(&body); errBind != nil || strings.TrimSpace(body.Name) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid mark"})
		return
	}
	madeAt, errMade := time.Parse(time.RFC3339Nano, strings.TrimSpace(body.MadeAt))
	if errMade != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid made_at"})
		return
	}
	marked, errMark := h.devyreHeld().mark(strings.TrimSpace(body.Name), madeAt, strings.TrimSpace(body.Digest), body.Forget, strings.TrimSpace(body.For))
	if errMark != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to keep the mark"})
		return
	}
	if marked > 0 {
		log.WithFields(log.Fields{"marked": marked, "forget": body.Forget}).
			Info("claude long-lived token: a token held for the account's other computers changed the account it is held for")
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok", "marked": marked})
}

// DevyreCarryRestore handles POST /v8/management/credentials/carry/restore: the token a carried one
// replaced (made at made_at, of the credential named), which the ledger holds still, goes back into
// its file where the carried token there ended before it ever served here (the app knows: the carry's
// third attack, the M1 residual: a token that passed its check and died then left the account
// signed out on every computer, the working ones idle in the ledgers). The ended token goes: the API
// ended it. 409 `not_ended` where the file holds no carried token that ended, 404 where the ledger
// holds no such token. Answers `status` "restored".
func (h *Handler) DevyreCarryRestore(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	if !authseal.Enabled() {
		c.JSON(http.StatusConflict, gin.H{"error": "not_sealed"})
		return
	}
	var body devyreCarryNamed
	if errBind := c.ShouldBindJSON(&body); errBind != nil || strings.TrimSpace(body.Name) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid restore"})
		return
	}
	madeAt, errMade := time.Parse(time.RFC3339Nano, strings.TrimSpace(body.MadeAt))
	if errMade != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid made_at"})
		return
	}
	existing := h.findAuthForDelete(strings.TrimSpace(body.Name))
	if existing == nil || !coreauth.LongLived(existing) || !coreauth.CarriedIn(existing) ||
		coreauth.SignInStatusOf(existing).State != coreauth.SignInEnded {
		c.JSON(http.StatusConflict, gin.H{"error": "not_ended"})
		return
	}
	ledger := h.devyreHeld()
	token, ok := ledger.take(existing.ID, madeAt, strings.TrimSpace(body.Digest))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_held"})
		return
	}
	now := time.Now()
	text := func(key string) string {
		value, _ := existing.Metadata[key].(string)
		return strings.TrimSpace(value)
	}
	expire, endsAt, scope := token.Expire, token.EndsAt, token.Scope
	if expire == "" || endsAt == "" {
		// Held by a fork before it kept them: a year from its making, the life every one asks for.
		made, _ := time.Parse(time.RFC3339Nano, token.MadeAt)
		ends := made.Add(time.Duration(claude.LongLivedExpiresIn) * time.Second)
		expire, endsAt = ends.UTC().Format(time.RFC3339), tokenrefresh.FormatEnd(ends)
	}
	if scope == "" {
		scope = claude.LongLivedScope
	}
	deviceIDs := claude.NormalizeDeviceIDPool(claude.ReadDeviceIDPool(&existing.Metadata))
	storage := &claude.ClaudeTokenStorage{
		AccessToken:           token.AccessToken,
		LastRefresh:           token.MadeAt,
		Email:                 text("email"),
		AccountUUID:           text("account_uuid"),
		OrganizationUUID:      text("organization_uuid"),
		OrganizationName:      text("organization_name"),
		DeviceIDs:             deviceIDs,
		Expire:                expire,
		RefreshTokenExpiresAt: endsAt,
		Scope:                 scope,
		SetupToken:            true,
		RevocationToken:       token.RevocationToken,
		SignedInAt:            token.MadeAt,
		CarriedIn:             token.CarriedIn,
	}
	// The accounts it was carried or given under; one never shared was held for those alone.
	if token.CarriedIn || token.CarriedOut {
		storage.CarriedFor = append([]string(nil), token.For...)
	}
	if plan, okPlan := existing.Metadata["profile_plan"].(map[string]any); okPlan && len(plan) > 0 {
		storage.ProfilePlan = plan
	}
	metadata := map[string]any{"email": storage.Email, "account_uuid": storage.AccountUUID}
	if token.CarriedIn {
		metadata[coreauth.MetadataCarriedIn] = true
	}
	if token.CarriedOut {
		metadata[coreauth.MetadataCarriedOut] = true
	}
	if len(storage.CarriedFor) > 0 {
		metadata[coreauth.MetadataCarriedFor] = append([]string(nil), storage.CarriedFor...)
	}
	if storage.OrganizationUUID != "" {
		metadata["organization_uuid"] = storage.OrganizationUUID
	}
	if storage.OrganizationName != "" {
		metadata["organization_name"] = storage.OrganizationName
	}
	if len(deviceIDs) > 0 {
		metadata[claude.ClaudeDeviceIDsMetadataKey] = append([]string(nil), deviceIDs...)
	}
	// What the file kept to end still is, with it.
	devyreSetReplacedTokens(metadata, devyreReplacedTokensOf(existing))
	storage.SetMetadata(metadata)
	record := &coreauth.Auth{
		ID:       existing.ID,
		Provider: "claude",
		FileName: existing.FileName,
		Storage:  storage,
		Metadata: metadata,
		Disabled: existing.Disabled,
	}
	if _, errSave := h.saveTokenRecord(c.Request.Context(), record); errSave != nil {
		ledger.hold(token)
		log.Warnf("claude long-lived token: a replaced token could not be put back: %v", errSave)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to put the token back"})
		return
	}
	log.WithFields(log.Fields{"auth_index": existing.SignInIndex(), "at": now.UTC().Format(time.RFC3339)}).
		Info("claude long-lived token: a carried token ended before it served here; the one it replaced is back")
	c.JSON(http.StatusOK, gin.H{"status": "restored", "name": existing.FileName})
}

// devyreCarryRefusedRequest is the body of POST /v8/management/credentials/carry/refused.
type devyreCarryRefusedRequest struct {
	devyreCarryNamed
	// Refusal is what another computer holding the same token found: `revoked` or `ended` (the API
	// ended it: revoked, or past its end), or `terms` (Claude refuses its account until the updated
	// terms are accepted).
	Refusal string `json:"refusal"`
	// Since is since when it found it so.
	Since  string `json:"since"`
	Answer string `json:"answer,omitempty"`
}

// DevyreCarryRefused handles POST /v8/management/credentials/carry/refused: what another computer
// holding the same long-lived token (made at made_at) found of it, which is the token's here too:
// ended (`revoked`, `ended`: its sign-in ends here, and nothing sends it again) or held for its
// account's terms (`terms`: held as a refusal here holds it, unless a request on it worked here
// since then). Answers `status` "ended", "held" or "kept" (nothing changed: ended or held already,
// or it worked since); 409 `another_token` where the credential holds another token.
func (h *Handler) DevyreCarryRefused(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	var body devyreCarryRefusedRequest
	if errBind := c.ShouldBindJSON(&body); errBind != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid refusal"})
		return
	}
	madeAt, errMade := time.Parse(time.RFC3339Nano, strings.TrimSpace(body.MadeAt))
	since, errSince := time.Parse(time.RFC3339Nano, strings.TrimSpace(body.Since))
	if errMade != nil || errSince != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid times"})
		return
	}
	auth := h.findAuthForDelete(strings.TrimSpace(body.Name))
	if auth == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "auth credential not found"})
		return
	}
	// Another token made at the same time is another token's word.
	if digest := strings.TrimSpace(body.Digest); digest != "" {
		held, _ := auth.Metadata["access_token"].(string)
		if coreauth.CarriedTokenDigest(held) != digest {
			c.JSON(http.StatusConflict, gin.H{"error": "another_token"})
			return
		}
	}
	now := time.Now()
	ctx := c.Request.Context()
	var changed bool
	var errRefused error
	switch body.Refusal {
	case "revoked":
		changed, errRefused = h.authManager.DevyreEndCarried(ctx, auth.ID, madeAt, tokenrefresh.KindRevoked, body.Answer, now)
	case "ended":
		changed, errRefused = h.authManager.DevyreEndCarried(ctx, auth.ID, madeAt, tokenrefresh.KindEnded, body.Answer, now)
	case "terms":
		changed, errRefused = h.authManager.DevyreHoldTermsFrom(ctx, auth.ID, madeAt, since, now)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid refusal"})
		return
	}
	if errRefused != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "another_token"})
		return
	}
	status := "kept"
	if changed && body.Refusal == "terms" {
		status = "held"
	} else if changed {
		status = "ended"
	}
	c.JSON(http.StatusOK, gin.H{"status": status})
}
