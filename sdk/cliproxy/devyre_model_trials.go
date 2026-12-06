package cliproxy

// devyre: a model no account's list names, sent on trial to the accounts whose list their provider
// will not show, and the provider's own answer decides (devyre_claude_model_trials.go for Claude's,
// devyre_codex_model_trials.go for OpenAI's). One set of trials a provider: the models on trial by
// credential, and the models every credential they were sent to refused, with when.

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// devyreModelTrials holds one provider's models sent on trial, by credential, and the models every
// credential sent one refused, with when.
type devyreModelTrials struct {
	// ttl is how long a model every credential it was sent to refused is not sent on trial again.
	ttl time.Duration
	// info is the registry's description of a model on trial, as the provider's entry would be.
	info func(id string) *ModelInfo

	mu sync.Mutex
	// byAuth holds, per credential ID, the trial models by their lower-cased id, and whether the
	// provider served it there.
	byAuth map[string]map[string]*devyreModelTrial
	// refused holds, by lower-cased model id, when the last credential it was sent to refused it.
	refused map[string]time.Time
}

type devyreModelTrial struct {
	id     string
	served bool
}

func newDevyreModelTrials(ttl time.Duration, info func(id string) *ModelInfo) *devyreModelTrials {
	return &devyreModelTrials{
		ttl:     ttl,
		info:    info,
		byAuth:  make(map[string]map[string]*devyreModelTrial),
		refused: make(map[string]time.Time),
	}
}

// infos returns the registry's description of each model on trial for authID.
func (t *devyreModelTrials) infos(authID string) []*ModelInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	trials := t.byAuth[authID]
	out := make([]*ModelInfo, 0, len(trials))
	for _, trial := range trials {
		if info := t.info(trial.id); info != nil {
			out = append(out, info)
		}
	}
	return out
}

// send puts model on trial for each of auths, unless every credential it was sent to lately
// refused it, and reports whether it did.
func (t *devyreModelTrials) send(model string, auths []*coreauth.Auth, now time.Time) bool {
	key := strings.ToLower(model)
	t.mu.Lock()
	defer t.mu.Unlock()
	if at, ok := t.refused[key]; ok && now.Sub(at) < t.ttl {
		return false
	}
	delete(t.refused, key)
	for _, auth := range auths {
		trials := t.byAuth[auth.ID]
		if trials == nil {
			trials = make(map[string]*devyreModelTrial)
			t.byAuth[auth.ID] = trials
		}
		if trials[key] == nil {
			trials[key] = &devyreModelTrial{id: model}
		}
	}
	return len(auths) > 0
}

// answered takes the provider's answer to a request on trial: served, kept; refused (the provider
// does not serve the model), taken back from authID, and reported (taken) so the credential's models
// are registered again; refusedEverywhere once no credential holds it on trial any more.
func (t *devyreModelTrials) answered(authID, model string, served, refused bool, now time.Time) (onTrial, taken, refusedEverywhere bool) {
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
	case refused && !trial.served:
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
func (t *devyreModelTrials) retain(keep map[string]struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for authID := range t.byAuth {
		if _, ok := keep[authID]; !ok {
			delete(t.byAuth, authID)
		}
	}
}

// devyreTrialJudge is how a provider's trials take its answers (devyreModelTrials.judge).
type devyreTrialJudge struct {
	// provider is the results' provider ("claude", "codex").
	provider string
	// site names the provider in the log ("Anthropic", "OpenAI").
	site string
	// refused reports whether a failed request's error is the provider not serving model.
	refused func(err *coreauth.Error, model string) bool
	// register registers the credential authID's models again.
	register func(authID string)
	now      func() time.Time
}

// judge is the result policy that takes the provider's answers to the requests on trial: its refusal
// of the model is the request's own, never the credential's model hold (12 hours), and takes the
// model back from the credential.
func (t *devyreModelTrials) judge(j devyreTrialJudge) coreauth.ResultPolicyFunc {
	return func(_ context.Context, result coreauth.Result) coreauth.Result {
		if !strings.EqualFold(strings.TrimSpace(result.Provider), j.provider) {
			return result
		}
		model := result.RouteModel
		if strings.TrimSpace(model) == "" {
			model = result.Model
		}
		refused := !result.Success && result.Error != nil && j.refused(result.Error, model)
		onTrial, taken, everywhere := t.answered(result.AuthID, model, result.Success, refused, j.now())
		if !onTrial || !taken {
			return result
		}
		spared := *result.Error
		result.Error = spared.MarkRequestScoped()
		j.register(result.AuthID)
		if everywhere {
			log.Infof("%s account models: %s does not serve %s to the accounts it was sent to; refused as unknown for %s", j.provider, j.site, model, t.ttl)
		}
		return result
	}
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
