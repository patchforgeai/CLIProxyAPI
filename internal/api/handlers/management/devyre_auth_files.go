package management

import (
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authdir"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/authseal"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyreFolderSaid adds to a /v8 credentials listing (`v8`) that the router runs without a hold on
// its auth folder (`auth_folder_unlocked`: its filesystem takes no lock, so a second router on it
// could refresh beside this one; authdir.Unheld), for a supervising app to say where the person
// sees the accounts. Absent while it holds the folder, and from the deprecated /v0 listing.
func (h *Handler) devyreFolderSaid(answer gin.H, v8 bool) gin.H {
	if v8 && authdir.Unheld() {
		answer["auth_folder_unlocked"] = true
	}
	// devyre: its token files are sealed at rest (`-auth-files-key-stdin`, internal/authseal): a
	// supervising app carries long-lived tokens only to and from such a router (devyre_carry.go).
	if v8 && authseal.Enabled() {
		answer["auth_files_sealed"] = true
		if !authdir.Unheld() {
			answer["codex_vault"] = true
		}
	}
	// devyre: the long-lived tokens held for the account's other computers (devyre_held_tokens.go),
	// which the app releases once none of them serves with one: listed while there are any, each
	// by its credential's name (which may be gone), when it was made and its digest, never a token.
	if v8 && h != nil && h.cfg != nil {
		if held := h.devyreHeld().listed(); len(held) > 0 {
			answer["held_tokens"] = held
		}
	}
	return answer
}

// devyreAddAccountIdentity lists a credential's account_uuid and organization_uuid (a Claude
// account's, from its OAuth profile, which the executor keeps in the credential's metadata at
// sign-in, first use and every refresh), which a supervising app used to read from the auth file
// itself: once the file is sealed (internal/authseal) only this process can read it. The
// organization is what the file's name hashes (claude.CredentialFileName), so an app tells which
// organization a credential is of where its name does not say: a legacy name of the address alone,
// or one an address change left behind.
func devyreAddAccountIdentity(entry gin.H, auth *coreauth.Auth) {
	if entry == nil || auth == nil || auth.Metadata == nil {
		return
	}
	for _, key := range []string{"account_uuid", "organization_uuid"} {
		if value, ok := auth.Metadata[key].(string); ok {
			if trimmed := strings.TrimSpace(value); trimmed != "" {
				entry[key] = trimmed
			}
		}
	}
}

// devyreAddSignIn lists the credential's sign-in on /v8/management/credentials alone, for every
// credential, empty when there is nothing to say (the deprecated /v0 listing stays as upstream
// has it; devyre/README.md, "A sign-in's life"):
//
//   - `ends_at`: when the provider ends the sign-in, while an answer has said;
//   - `access_expires_at`: when its access token runs out, and `renews`: whether the router
//     renews it by itself (coreauth.RenewsAccessToken);
//   - `long_lived`: a long-lived token (coreauth.LongLived), which nothing renews and whose
//     sign-in ends when it does: its `ends_at` is its `access_expires_at`, and `made_at`, when it
//     was made, its name among the computers it is carried to, with its `digest` and `served_at`,
//     when a request on it last worked in this run; `carried_in`: a token another computer's
//     sign-in made, carried here (devyre_carry.go); `inference_only`: a
//     token whose scope reaches inference alone (coreauth.InferenceOnly), whose usage, profile and
//     settings nothing asks; `profile_plan`: what its one profile lookup said of the plan;
//     `long_lived_refused`: a sign-in that asked for a long-lived token and went on as a
//     four-week one, Claude having refused it (`at`, its `status` and `answer`);
//   - `state`: `retrying` (its last refresh failed in passing, or the provider's API refused its
//     access token, tried again at `next_try_at`), `refusing` (the API refused a just-refreshed
//     token at two tries in a row, its refreshes fine: tried again at each next try, `next_try_at`
//     while held, and cleared by a request that works; never a sign-out) or `ended` (the provider
//     ended the sign-in), absent while it is fine, with `reason` (a tokenrefresh.Kind, or
//     `unauthorized` for the API's refusal: coreauth.SignInListedStatusOf), `cause` where an ended
//     sign-in's is known (`answer_lost`: its last refresh's answer never landed), `answer` (the
//     provider's, in a few words) and `since`; `asked_until`, for one retrying on a 429
//     (`reason` `rate_limited`), until when the provider asked to be left alone where its
//     Retry-After named it (an hour at most), absent where it named none and `next_try_at` is the
//     router's own pause (round 17 of Anvil's convenience audit, A2's review);
//   - `refresh_refused`: the run of the token endpoint's refusals of its refreshes that said the
//     same, each a 4xx it answered itself (an unknown 4xx, Claude's 401 without an invalid grant, a
//     403 that is not Cloudflare's page; never a 408 or a 429): its first and latest refusals
//     (`since`, `last`, the latest at most 15 minutes late), the 4xx the latest gave (`status`) and
//     a digest of what they said (`refusal`, "" for no words), as its token file keeps it across
//     restarts until a refresh works or the sign-in ends (coreauth.RefreshRefusedOf). A supervising
//     app offers a new sign-in once its first and latest are hours apart with the access token run
//     out (round 14 of Anvil's convenience audit, A/B's F2, and its review).
//
// devyreListSignIn lists auth's sign-in (devyreAddSignIn) with a save of its tokens that keeps
// failing, while it does: `save_pending`, with since when, how many tries and why the last failed
// (`disk_full`, `denied`, `locked` or `failed`; coreauth.PendingSaveOf). The router tries it again
// until it lands, a second doubling to a minute apart; a supervising app shows it on the account
// (round 9 of Anvil's convenience audit, F6: a full disk was said in the log alone).
func (h *Handler) devyreListSignIn(entry gin.H, auth *coreauth.Auth) {
	devyreAddSignIn(entry, auth)
	if h == nil || h.authManager == nil || auth == nil {
		return
	}
	if vault, ok := auth.Metadata["anvil_vault"].(string); ok && vault != "" && auth.Provider == "codex" {
		entry["anvil_vault"] = vault
		_, entry["anvil_pending"] = auth.Metadata["anvil_handoff"]
		if access, ok := auth.Metadata["access_token"].(string); ok && access != "" {
			entry["anvil_access_stamp"] = devyreAccessStamp(access)
		}
	}
	pending, ok := h.authManager.PendingSaveOf(auth.ID)
	if !ok {
		return
	}
	if signIn, isMap := entry["sign_in"].(gin.H); isMap {
		signIn["save_pending"] = gin.H{"since": pending.Since.UTC(), "tries": pending.Tries, "reason": pending.Reason}
	}
}

func devyreAddSignIn(entry gin.H, auth *coreauth.Auth) {
	if entry == nil || auth == nil {
		return
	}
	signIn := gin.H{}
	if ends, ok := coreauth.SignInEndsAt(auth); ok {
		signIn["ends_at"] = ends.UTC()
	}
	if expires, ok := auth.AccessTokenExpirationTime(); ok && !expires.IsZero() {
		signIn["access_expires_at"] = expires.UTC()
		signIn["renews"] = coreauth.RenewsAccessToken(auth)
	}
	if coreauth.LongLived(auth) {
		signIn["long_lived"] = true
		// When it was made: the token's name among the computers it is carried to (devyre_carry.go),
		// its digest, which tells two made at the same time apart, and when it last served here.
		if madeAt, ok := coreauth.LongLivedMadeAt(auth); ok {
			signIn["made_at"] = claude.SignedInAtText(madeAt)
			if token, _ := auth.Metadata["access_token"].(string); strings.TrimSpace(token) != "" {
				signIn["digest"] = coreauth.CarriedTokenDigest(token)
			}
			if served := coreauth.LongLivedServedAt(auth); !served.IsZero() {
				signIn["served_at"] = served.UTC()
			}
		}
	}
	if coreauth.CarriedIn(auth) {
		signIn["carried_in"] = true
	}
	if coreauth.InferenceOnly(auth) {
		signIn["inference_only"] = true
	}
	if plan, ok := auth.Metadata["profile_plan"].(map[string]any); ok && len(plan) > 0 {
		signIn["profile_plan"] = plan
	}
	if at, status, answer, ok := coreauth.LongLivedRefusedOf(auth); ok {
		refused := gin.H{"at": at.UTC()}
		if status != 0 {
			refused["status"] = status
		}
		if answer != "" {
			refused["answer"] = answer
		}
		signIn["long_lived_refused"] = refused
	}
	if left, ok := devyreReplacedTokenLeftAt(auth); ok && time.Since(left) < devyreReplacedTokenLeftFor {
		entry["replaced_token_left"] = left.UTC()
	}
	devyreAddHold(entry, "terms_held", auth, coreauth.TermsHeldSince)
	devyreAddHold(entry, "organization_held", auth, coreauth.OrganizationHeldSince)
	status := coreauth.SignInListedStatusAcrossRestarts(auth, time.Now())
	// Since when the token file keeps the API refusing the token, null for none: a request on it
	// worked since (or it never kept refusing), which a supervising app reads so (the attack's
	// fourth round). Listed for every sign-in with an access token, so a supervising app tells this
	// router's null from an older router that says nothing of it (the fifth round).
	if _, ok := signIn["access_expires_at"]; ok {
		signIn["refused_since"] = nil
	}
	if since, ok := coreauth.APIRefusedSince(auth); ok {
		signIn["refused_since"] = since.UTC()
	}
	// Since when the API has refused its reads with the token it holds (its usage, resets, catalog),
	// held now or not, until a read works on it: how old its reading is (round 11 of Anvil's
	// convenience audit, F5). When a read last worked on that token after the last request the API
	// refused: the API takes the token again (round 11, A1).
	if since, ok := coreauth.ReadsRefusedSince(auth); ok {
		signIn["reads_refused_since"] = since.UTC()
	}
	// When a read renewed its token in this hold of reads, kept in its file until a read works: a
	// read refusal listed with it outlasted a renewal, which a new token did not change, and counts
	// toward the hours before a supervising app offers a sign-in once a request is refused too
	// (round 13 of Anvil's convenience audit, A/B's F8).
	if at, ok := coreauth.ReadRenewedAt(auth); ok {
		signIn["read_renewed_at"] = at.UTC()
	}
	if at, ok := coreauth.ReadWorksAt(auth); ok {
		signIn["read_works_at"] = at.UTC()
	}
	if run, ok := coreauth.RefreshRefusedOf(auth); ok {
		signIn["refresh_refused"] = gin.H{
			"status":  run.Status,
			"since":   run.Since.UTC(),
			"last":    run.Last.UTC(),
			"refusal": run.Refusal,
		}
	}
	if status.State != coreauth.SignInFine {
		signIn["state"] = string(status.State)
		signIn["reason"] = string(status.Reason)
		if status.Cause != "" {
			signIn["cause"] = status.Cause
		}
		if status.Answer != "" {
			signIn["answer"] = status.Answer
		}
		if !status.Since.IsZero() {
			signIn["since"] = status.Since.UTC()
		}
		if status.State != coreauth.SignInEnded && !status.NextTryAt.IsZero() {
			signIn["next_try_at"] = status.NextTryAt.UTC()
		}
		if !status.AskedUntil.IsZero() {
			signIn["asked_until"] = status.AskedUntil.UTC()
		}
	}
	// Listed even with nothing to say: a supervising app then knows this router says it, and
	// reads an end it does not give as unknown rather than as a router that never would. Beside
	// it, `terms_held`: an inference-only token Claude refused for terms its owner has not
	// accepted, held since `since` and asked again at `next_try_at` (devyre_account_hold_try.go);
	// `organization_held`: the same for an account Claude refuses for its organization; and
	// `replaced_token_left`: when a long-lived token a new sign-in replaced could not be proved
	// ended, for 30 days (devyre_long_lived.go).
	entry["sign_in"] = signIn
}

// devyreAddHold lists an account's hold (coreauth devyre_account_hold.go) under key, where heldSince
// says there is one: since when, and when the router asks again.
func devyreAddHold(entry gin.H, key string, auth *coreauth.Auth, heldSince func(*coreauth.Auth) (since, until time.Time)) {
	since, until := heldSince(auth)
	if since.IsZero() {
		return
	}
	held := gin.H{"since": since.UTC()}
	if !until.IsZero() {
		held["next_try_at"] = until.UTC()
	}
	entry[key] = held
}
