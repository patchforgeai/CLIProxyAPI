package cliproxy

// devyre: a Claude model no list names, sent to the accounts whose list Anthropic would not show
// (round 5 of Anvil's convenience audit, finding 3). The router refused such a model as unknown
// before any account was asked: a credential whose models lookup Anthropic forbids (403) stands
// on the third party's catalog alone, so a model Anthropic released and the catalog lacks was
// refused for its accounts ("None of your accounts serves this model."), every day, though
// Anthropic may well serve it to them: one of this Mac's accounts has had every lookup forbidden
// since 2026-11-27, and a long-lived token's scope may forbid it to every account. Such a model,
// of Claude's family (its id starts "claude"), now goes to those credentials, on trial: registered
// for them as Anthropic's entry would describe it, and Anthropic's own answer decides. It serves:
// kept for the launch. Anthropic answers 404: taken back from that credential, the answer being
// the request's own (no 12-hour hold of the model), and once every credential it was sent to said
// so, not sent on trial again for devyreClaudeModelsTTL. A credential whose list Anthropic shows
// decides by its list, as before, so a model no shown list names, while no list is forbidden, is
// refused as unknown as before.

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// devyreClaudeTrials holds the models sent on trial, by credential, and the models every
// credential sent one answered 404 for, with when.
type devyreClaudeTrials struct {
	mu sync.Mutex
	// byAuth holds, per credential ID, the trial models by their lower-cased id, and whether
	// Anthropic served it there.
	byAuth map[string]map[string]*devyreClaudeTrial
	// refused holds, by lower-cased model id, when the last credential it was sent to answered 404.
	refused map[string]time.Time
}

type devyreClaudeTrial struct {
	id     string
	served bool
}

// devyreTrials is the one set the registration reads (devyreWithAccountClaudeModels).
var devyreTrials = newDevyreClaudeTrials()

func newDevyreClaudeTrials() *devyreClaudeTrials {
	return &devyreClaudeTrials{
		byAuth:  make(map[string]map[string]*devyreClaudeTrial),
		refused: make(map[string]time.Time),
	}
}

// devyreClaudeFamily reports whether model is one of Claude's (its id starts "claude").
func devyreClaudeFamily(model string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(model)), "claude")
}

// infos returns the registry's description of each model on trial for authID.
func (t *devyreClaudeTrials) infos(authID string) []*ModelInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	trials := t.byAuth[authID]
	out := make([]*ModelInfo, 0, len(trials))
	for _, trial := range trials {
		if info := claudeaccountmodels.ModelInfo(claudeaccountmodels.Entry{ID: trial.id}); info != nil {
			out = append(out, info)
		}
	}
	return out
}

// send puts model on trial for each of auths, unless every credential it was sent to lately
// answered 404 for it, and reports whether it did.
func (t *devyreClaudeTrials) send(model string, auths []*coreauth.Auth, now time.Time) bool {
	key := strings.ToLower(model)
	t.mu.Lock()
	defer t.mu.Unlock()
	if at, ok := t.refused[key]; ok && now.Sub(at) < devyreClaudeModelsTTL {
		return false
	}
	delete(t.refused, key)
	for _, auth := range auths {
		trials := t.byAuth[auth.ID]
		if trials == nil {
			trials = make(map[string]*devyreClaudeTrial)
			t.byAuth[auth.ID] = trials
		}
		if trials[key] == nil {
			trials[key] = &devyreClaudeTrial{id: model}
		}
	}
	return len(auths) > 0
}

// answered takes Anthropic's answer to a request on trial: served, kept; 404, taken back from
// authID, and reported (taken) so the credential's models are registered again; refusedEverywhere
// once no credential holds it on trial any more.
func (t *devyreClaudeTrials) answered(authID, model string, served, notFound bool, now time.Time) (onTrial, taken, refusedEverywhere bool) {
	key := strings.ToLower(strings.TrimSpace(thinking.ParseSuffix(model).ModelName))
	t.mu.Lock()
	defer t.mu.Unlock()
	trial := t.byAuth[authID][key]
	if trial == nil {
		return false, false, false
	}
	switch {
	case served:
		trial.served = true
		return true, false, false
	case notFound && !trial.served:
		delete(t.byAuth[authID], key)
		if len(t.byAuth[authID]) == 0 {
			delete(t.byAuth, authID)
		}
		for _, trials := range t.byAuth {
			if trials[key] != nil {
				return true, true, false
			}
		}
		t.refused[key] = now
		return true, true, true
	default:
		return true, false, false
	}
}

// retain forgets the trials of credentials keep does not hold (removed ones).
func (t *devyreClaudeTrials) retain(keep map[string]struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for authID := range t.byAuth {
		if _, ok := keep[authID]; !ok {
			delete(t.byAuth, authID)
		}
	}
}

// devyreTryUnlisted sends model on trial to the credentials whose list Anthropic refuses for good
// (a 401 or 403 counted as its answer, or its reads held: devyreDefinitiveRefusal), where no
// registration serves it, the accounts' lists are known (none is pending: a pending one may still
// list it, and the router's passing refusal waits for it) and it is of Claude's family. It reports
// whether it did, so the request is routed to them.
func (l *devyreClaudeModelLearner) devyreTryUnlisted(model string) bool {
	if !devyreClaudeFamily(model) || l.served(model) {
		return false
	}
	if pending, _ := l.Pending(); pending {
		return false
	}
	var forbidden []*coreauth.Auth
	for _, auth := range l.credentials() {
		if l.listRefused(auth.ID) {
			forbidden = append(forbidden, auth)
		}
	}
	if !l.trials.send(model, forbidden, l.now()) {
		return false
	}
	for _, auth := range forbidden {
		l.register(auth)
	}
	log.WithField("accounts", len(forbidden)).
		Infof("claude account models: no list names %s; sent to the accounts whose list Anthropic forbids, for its answer to decide", model)
	return true
}

// listRefused reports whether authID's last lookup was refused for good (its list forbidden, or
// another definitive refusal), so its registration stands on the catalog alone.
func (l *devyreClaudeModelLearner) listRefused(authID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, refused := l.refusedLists[authID]
	return refused
}

// devyreTrialResult is the result policy that takes Anthropic's answers to the requests on trial
// (devyreClaudeTrials.answered): a 404 is the request's own, never the credential's model hold,
// and takes the model back from the credential.
func (l *devyreClaudeModelLearner) devyreTrialResult(_ context.Context, result coreauth.Result) coreauth.Result {
	if !strings.EqualFold(strings.TrimSpace(result.Provider), "claude") {
		return result
	}
	model := result.RouteModel
	if strings.TrimSpace(model) == "" {
		model = result.Model
	}
	notFound := !result.Success && result.Error != nil && result.Error.StatusCode() == http.StatusNotFound
	onTrial, taken, everywhere := l.trials.answered(result.AuthID, model, result.Success, notFound, l.now())
	if !onTrial {
		return result
	}
	if taken {
		spared := *result.Error
		result.Error = spared.MarkRequestScoped()
		for _, auth := range l.credentials() {
			if auth.ID == result.AuthID {
				l.register(auth)
			}
		}
		if everywhere {
			log.Infof("claude account models: Anthropic does not serve %s to the accounts it was sent to; refused as unknown for %s", model, devyreClaudeModelsTTL)
		}
	}
	return result
}

// devyreChainResultPolicy runs first, then next, on each result.
func devyreChainResultPolicy(first coreauth.ResultPolicy, next coreauth.ResultPolicyFunc) coreauth.ResultPolicy {
	if first == nil {
		return next
	}
	return coreauth.ResultPolicyFunc(func(ctx context.Context, result coreauth.Result) coreauth.Result {
		return next(ctx, first.ApplyResultPolicy(ctx, result))
	})
}
