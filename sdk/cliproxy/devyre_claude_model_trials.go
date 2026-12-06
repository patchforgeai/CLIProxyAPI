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
// so, not sent on trial again for devyreClaudeModelsTTL (devyre_model_trials.go, the trials both
// providers share; OpenAI's since round 13, A/B's F2). A credential whose list Anthropic shows
// decides by its list, as before, so a model no shown list names, while no list is forbidden, is
// refused as unknown as before.

import (
	"context"
	"net/http"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// devyreTrials are Claude's models on trial, the one set the registration reads
// (devyreWithAccountClaudeModels), each described as Anthropic's entry would describe it.
var devyreTrials = newDevyreClaudeTrials()

func newDevyreClaudeTrials() *devyreModelTrials {
	return newDevyreModelTrials(devyreClaudeModelsTTL, func(id string) *ModelInfo {
		return claudeaccountmodels.ModelInfo(claudeaccountmodels.Entry{ID: id})
	})
}

// devyreTryUnlisted sends model on trial to the credentials whose list Anthropic refuses for good
// (a 401 or 403 counted as its answer, or its reads held: devyreDefinitiveRefusal), where no
// registration serves it, the accounts' lists are known (none is pending: a pending one may still
// list it, and the router's passing refusal waits for it) and it is of Claude's family. It reports
// whether it did, so the request is routed to them.
func (l *devyreClaudeModelLearner) devyreTryUnlisted(model string) bool {
	if handlers.ModelFamily(model) != "claude" || l.served(model) {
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
// (devyreModelTrials.judge): a 404 is the request's own, never the credential's model hold, and
// takes the model back from the credential.
func (l *devyreClaudeModelLearner) devyreTrialResult(ctx context.Context, result coreauth.Result) coreauth.Result {
	return l.trials.judge(devyreTrialJudge{
		provider: "claude",
		site:     "Anthropic",
		refused: func(err *coreauth.Error, _ string) bool {
			return err.StatusCode() == http.StatusNotFound
		},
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
