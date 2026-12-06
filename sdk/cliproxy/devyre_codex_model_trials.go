package cliproxy

// devyre: a model of OpenAI's families no Codex account's list names, sent to the accounts whose
// list OpenAI would not show, as Claude's are to Anthropic's (devyre_claude_model_trials.go; round
// 13 of Anvil's convenience audit, A/B's F2). A ChatGPT account whose catalog lookup OpenAI refuses
// for good (devyreDefinitiveRefusal) counts as answered with no models of its own, so it stands on
// the third party's catalog alone: the embedded one until the remote one lands, and both lack a
// model OpenAI released after them (in December 2026 the embedded one lacked gpt-6.1-terra,
// gpt-6.2-sol and gpt-6.2-astra). Such a model was refused as unknown before OpenAI was asked, and
// a session that named it failed on "Choose another model" for good, after a restart before the
// remote catalog landed, or for a model it does not list yet.
//
// Now, two ways, as for Claude:
//
//   - While the remote catalog is on its way (registry.RemoteCatalogLoading), a credential standing
//     on the catalog alone keeps the accounts' lists pending (Pending), devyreCodexCatalogWait at
//     most from the router's start: a model the remote catalog lists is then served as it lands,
//     and one refused meanwhile is refused as passing (models_not_known_yet), never as unknown.
//   - Past that, a model of OpenAI's families (gpt…, codex…, o3 and the like: handlers.ModelFamily)
//     that no registration serves goes, on trial, to the credentials standing on the catalog alone:
//     registered for them as OpenAI's entry would describe it (the catalog's own where it knows the
//     model), and OpenAI's own answer decides. It serves: kept for the launch. OpenAI refuses the
//     model ("The '…' model is not supported when using Codex with a ChatGPT account.", or a
//     model_not_found code, never a parameter's refusal): taken back from that credential, the answer being the request's own (no 12-hour hold
//     of the model), and once every credential it was sent to said so, not sent on trial again for
//     devyreCodexModelsTTL. A credential whose list OpenAI shows decides by its list, as before.

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/codexaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
	"github.com/tidwall/gjson"
)

// devyreCodexCatalogWait bounds, from the router's start, how long a credential standing on the
// catalog alone stays pending while the remote catalog is on its way: as long as a list counts as
// not known at all (handlers.ModelsKnownBackstop), past the first download's two tries (30 s each)
// and the first try again a minute after a start with no network yet. Past it, a model no list
// names goes on trial.
const devyreCodexCatalogWait = handlers.ModelsKnownBackstop

// devyreCodexTrials are OpenAI's models on trial, the one set the registration reads
// (devyreWithAccountCodexModels).
var devyreCodexTrials = newDevyreCodexTrials()

func newDevyreCodexTrials() *devyreModelTrials {
	return newDevyreModelTrials(devyreCodexModelsTTL, func(id string) *ModelInfo {
		// The catalog's description where it knows the model, else one of its id alone.
		return codexaccountmodels.ModelInfo(map[string]any{"slug": id})
	})
}

// standsOnCatalog reports whether authID's lookup was answered with no models of its own (OpenAI
// refused its list for good, or listed nothing): its registration is the catalog's alone.
func (l *devyreCodexModelLearner) standsOnCatalog(authID string) bool {
	learned, ok := l.store.Get(authID)
	return ok && len(learned.Entries) == 0
}

// awaitsCatalog reports whether a credential of credentials stands on the catalog alone while the
// remote catalog is on its way, within devyreCodexCatalogWait of the start (Pending), and how long
// until that bound.
func (l *devyreCodexModelLearner) awaitsCatalog(credentials []*coreauth.Auth) (bool, time.Duration) {
	left := devyreCodexCatalogWait - l.now().Sub(l.startedAt)
	if left <= 0 || !l.catalogLoading() {
		return false, 0
	}
	for _, auth := range credentials {
		if l.standsOnCatalog(auth.ID) {
			return true, left
		}
	}
	return false, 0
}

// devyreTryUnlisted sends model on trial to the credentials standing on the catalog alone, where it
// is of OpenAI's families, no registration serves it and the accounts' lists are known (none is
// pending, the remote catalog's wait included). It reports whether it did, so the request is
// routed to them.
func (l *devyreCodexModelLearner) devyreTryUnlisted(model string) bool {
	if handlers.ModelFamily(model) != "codex" || l.served(model) {
		return false
	}
	if pending, _ := l.Pending(""); pending {
		return false
	}
	var standing []*coreauth.Auth
	for _, auth := range l.credentials() {
		if l.standsOnCatalog(auth.ID) {
			standing = append(standing, auth)
		}
	}
	if !l.trials.send(model, standing, l.now()) {
		return false
	}
	for _, auth := range standing {
		l.register(auth)
	}
	log.WithField("accounts", len(standing)).
		Infof("codex account models: no list names %s; sent to the accounts whose list OpenAI refuses, for its answer to decide", model)
	return true
}

// devyreTrialResult is the result policy that takes OpenAI's answers to the requests on trial
// (devyreModelTrials.judge).
func (l *devyreCodexModelLearner) devyreTrialResult(ctx context.Context, result coreauth.Result) coreauth.Result {
	return l.trials.judge(devyreTrialJudge{
		provider: "codex",
		site:     "OpenAI",
		refused:  devyreCodexModelRefused,
		register: func(authID string) {
			for _, auth := range l.credentials() {
				if auth.ID == authID {
					l.register(auth)
				}
			}
		},
		now: l.now,
	})(ctx, result)
}

// devyreCodexModelRefused reports whether a failed request on model (a 400 or a 404) is OpenAI not
// serving the model to the account: its words for that, naming the model ("The 'gpt-6.1-terra'
// model is not supported when using Codex with a ChatGPT account."), or the code model_not_found.
// Nothing else: OpenAI words a parameter or a tool it refuses for a model alike, naming the model
// with "is not supported" ("Unsupported value: 'low' is not supported with the '…' model."), which
// is the request's own fault and says nothing of the model (the round's review: the first match
// took the model back on such a 400).
func devyreCodexModelRefused(err *coreauth.Error, model string) bool {
	switch err.StatusCode() {
	case http.StatusBadRequest, http.StatusNotFound:
	default:
		return false
	}
	text := strings.ToLower(err.Message)
	if strings.Contains(text, "unsupported value") || strings.Contains(text, "unsupported parameter") {
		return false
	}
	for _, path := range []string{"error.code", "code", "detail.code"} {
		if code := gjson.Get(err.Message, path); code.Type == gjson.String && strings.EqualFold(code.String(), "model_not_found") {
			return true
		}
	}
	id := strings.ToLower(strings.TrimSpace(thinking.ParseSuffix(model).ModelName))
	return id != "" && strings.Contains(text, "'"+id+"' model is not supported when using codex")
}
