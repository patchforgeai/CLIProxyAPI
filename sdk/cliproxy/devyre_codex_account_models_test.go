package cliproxy

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/codexaccountmodels"
	internalregistry "github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// fakeCodexModels is a learner's world: credentials, a clock, and OpenAI.
type fakeCodexModels struct {
	mu          sync.Mutex
	now         time.Time
	credentials []*coreauth.Auth
	// answers by credential ID: a catalog body, or an error.
	answers map[string]string
	fail    map[string]error
	// gate, when set, holds every lookup until it is closed.
	gate       chan struct{}
	fetched    []string // "<auth>@<version>"
	registered []string
}

func newFakeCodexModels(ids ...string) *fakeCodexModels {
	f := &fakeCodexModels{now: time.Unix(1_800_000_000, 0), answers: map[string]string{}, fail: map[string]error{}}
	for _, id := range ids {
		f.credentials = append(f.credentials, &coreauth.Auth{ID: id, Provider: "codex"})
		f.answers[id] = `{"models":[{"slug":"gpt-6.1-terra"},{"slug":"gpt-6.1-sol"}]}`
	}
	return f
}

func (f *fakeCodexModels) learner() *devyreCodexModelLearner {
	l := newDevyreCodexModelLearner(nil)
	l.store = codexaccountmodels.NewStore()
	l.now = func() time.Time {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.now
	}
	l.credentials = func() []*coreauth.Auth {
		f.mu.Lock()
		defer f.mu.Unlock()
		return append([]*coreauth.Auth(nil), f.credentials...)
	}
	l.fetch = func(ctx context.Context, auth *coreauth.Auth, version string) ([]byte, error) {
		f.mu.Lock()
		gate := f.gate
		f.fetched = append(f.fetched, auth.ID+"@"+version)
		f.mu.Unlock()
		if gate != nil {
			select {
			case <-gate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if err := f.fail[auth.ID]; err != nil {
			return nil, err
		}
		return []byte(f.answers[auth.ID]), nil
	}
	l.register = func(auth *coreauth.Auth) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.registered = append(f.registered, auth.ID)
	}
	return l
}

func (f *fakeCodexModels) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
}

func (f *fakeCodexModels) snapshot() (fetched, registered []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.fetched...), append([]string(nil), f.registered...)
}

// idle waits until no lookup runs (the goroutine that ends one closes its
// channel after clearing it).
func idle(t *testing.T, l *devyreCodexModelLearner) {
	t.Helper()
	l.mu.Lock()
	done := l.running
	l.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the lookup did not end")
	}
}

func TestDevyreCodexModels_EnsureLearnsBeforeTheListIsAnswered(t *testing.T) {
	f := newFakeCodexModels("codex-a.json", "codex-b.json")
	l := f.learner()

	l.Ensure(context.Background(), "0.163.0")
	fetched, registered := f.snapshot()
	if len(fetched) != 2 || len(registered) != 2 {
		t.Fatalf("fetched=%v registered=%v, want both credentials asked and registered before Ensure returned", fetched, registered)
	}
	learned, ok := l.store.Get("codex-a.json")
	if !ok || learned.ClientVersion != "0.163.0" || strings.Join(learned.Slugs(), ",") != "gpt-6.1-terra,gpt-6.1-sol" {
		t.Fatalf("learned = %+v", learned)
	}

	// Answered for this version and fresh: nothing is asked again.
	l.Ensure(context.Background(), "0.163.0")
	l.Ensure(context.Background(), "")
	l.Ensure(context.Background(), "0.150.0")
	if fetched, _ := f.snapshot(); len(fetched) != 2 {
		t.Fatalf("fetched = %v, want no new lookup", fetched)
	}

	// A newer client is answered for its own version.
	l.Ensure(context.Background(), "0.164.0")
	fetched, registered = f.snapshot()
	if len(fetched) != 4 || !strings.HasSuffix(fetched[3], "@0.164.0") {
		t.Fatalf("fetched = %v, want both asked for 0.164.0", fetched)
	}
	if len(registered) != 2 {
		t.Fatalf("registered = %v: the same models are no change", registered)
	}
	// An older client does not lower the version asked for.
	f.advance(devyreCodexModelsTTL)
	l.Ensure(context.Background(), "0.150.0")
	idle(t, l)
	fetched, _ = f.snapshot()
	if len(fetched) != 6 || !strings.HasSuffix(fetched[5], "@0.164.0") {
		t.Fatalf("fetched = %v, want the stale answers refreshed for 0.164.0", fetched)
	}
}

func TestDevyreCodexModels_StaleAnswersRefreshBehindTheList(t *testing.T) {
	f := newFakeCodexModels("codex-a.json")
	l := f.learner()
	l.Ensure(context.Background(), "0.163.0")

	f.advance(devyreCodexModelsTTL)
	gate := make(chan struct{})
	f.mu.Lock()
	f.gate = gate
	f.answers["codex-a.json"] = `{"models":[{"slug":"gpt-6.1-terra"},{"slug":"gpt-7-new"}]}`
	f.mu.Unlock()

	returned := make(chan struct{})
	go func() {
		l.Ensure(context.Background(), "0.163.0")
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("a stale answer must not hold the model list")
	}
	close(gate)
	idle(t, l)
	learned, _ := l.store.Get("codex-a.json")
	if strings.Join(learned.Slugs(), ",") != "gpt-6.1-terra,gpt-7-new" {
		t.Fatalf("learned = %v, want the refreshed answer", learned.Slugs())
	}
	if _, registered := f.snapshot(); len(registered) != 2 {
		t.Fatalf("registered = %v, want the changed credential registered again", registered)
	}
}

// A list asked fresh (Anvil's menu opening) has OpenAI asked again and waits for
// its answer, so a model OpenAI made available since is listed at once; within
// a minute of a lookup the answers stand, so menus opened often ask OpenAI at
// most once a minute.
func TestDevyreCodexModels_AListAskedFreshAsksOpenAIAgain(t *testing.T) {
	f := newFakeCodexModels("codex-a.json", "codex-b.json")
	l := f.learner()
	l.Ensure(context.Background(), "0.177.1")
	f.mu.Lock()
	f.answers["codex-a.json"] = `{"models":[{"slug":"gpt-6.3-astra"},{"slug":"gpt-6.2-astra"}]}`
	f.mu.Unlock()

	// Within the minute, what was answered stands.
	f.advance(devyreCodexModelsFreshGap - time.Second)
	l.Refresh(context.Background(), "0.177.1")
	if fetched, _ := f.snapshot(); len(fetched) != 2 {
		t.Fatalf("fetched = %v, want no lookup within a minute of the last", fetched)
	}
	// Any list, its answers short of the TTL, asks nothing.
	f.advance(time.Second)
	l.Ensure(context.Background(), "0.177.1")
	idle(t, l)
	if fetched, _ := f.snapshot(); len(fetched) != 2 {
		t.Fatalf("fetched = %v, want a list not asked fresh to ask nothing", fetched)
	}

	// Past it, every credential is asked again and the list waits for the answers.
	l.Refresh(context.Background(), "0.177.1")
	fetched, registered := f.snapshot()
	if len(fetched) != 4 || fetched[2] != "codex-a.json@0.177.1" && fetched[3] != "codex-a.json@0.177.1" {
		t.Fatalf("fetched = %v, want both credentials asked again for 0.177.1", fetched)
	}
	learned, _ := l.store.Get("codex-a.json")
	if strings.Join(learned.Slugs(), ",") != "gpt-6.3-astra,gpt-6.2-astra" {
		t.Fatalf("learned = %v, want OpenAI's new answer before Refresh returned", learned.Slugs())
	}
	if len(registered) != 3 {
		t.Fatalf("registered = %v, want the changed credential registered again", registered)
	}

	// One running is joined, not started twice, and waited for.
	f.advance(devyreCodexModelsFreshGap)
	gate := make(chan struct{})
	f.mu.Lock()
	f.gate = gate
	f.answers["codex-b.json"] = `{"models":[{"slug":"gpt-6.3-astra"}]}`
	f.mu.Unlock()
	returned := make(chan struct{}, 2)
	for range 2 {
		go func() {
			l.Refresh(context.Background(), "0.177.1")
			returned <- struct{}{}
		}()
	}
	select {
	case <-returned:
		t.Fatal("a list asked fresh returned before OpenAI answered")
	case <-time.After(100 * time.Millisecond):
	}
	close(gate)
	for range 2 {
		select {
		case <-returned:
		case <-time.After(5 * time.Second):
			t.Fatal("the lists asked fresh did not return once OpenAI answered")
		}
	}
	if fetched, _ := f.snapshot(); len(fetched) != 6 {
		t.Fatalf("fetched = %v, want one lookup for both lists", fetched)
	}
	if learned, _ := l.store.Get("codex-b.json"); strings.Join(learned.Slugs(), ",") != "gpt-6.3-astra" {
		t.Fatalf("learned = %v", learned.Slugs())
	}
}

func TestDevyreCodexModels_AFailedLookupKeepsWhatItHad(t *testing.T) {
	f := newFakeCodexModels("codex-a.json", "codex-b.json")
	l := f.learner()
	l.Ensure(context.Background(), "0.163.0")

	f.mu.Lock()
	f.fail["codex-a.json"] = errors.New("the catalog answered 401")
	f.answers["codex-b.json"] = `not json`
	f.mu.Unlock()
	l.Ensure(context.Background(), "0.164.0")
	for _, id := range []string{"codex-a.json", "codex-b.json"} {
		learned, ok := l.store.Get(id)
		if !ok || learned.ClientVersion != "0.163.0" || len(learned.Entries) != 2 {
			t.Fatalf("%s learned = %+v, want the earlier answer kept", id, learned)
		}
	}

	// A credential that just failed is not waited for again at once.
	before, _ := f.snapshot()
	l.Ensure(context.Background(), "0.164.0")
	if after, _ := f.snapshot(); len(after) != len(before) {
		t.Fatalf("fetched %v after %v, want no lookup while the failures are recent", after, before)
	}
	f.advance(devyreCodexModelsRetryGap)
	f.mu.Lock()
	delete(f.fail, "codex-a.json")
	f.answers["codex-b.json"] = `{"models":[{"slug":"gpt-6.1-terra"}]}`
	f.mu.Unlock()
	l.Ensure(context.Background(), "0.164.0")
	if learned, _ := l.store.Get("codex-b.json"); learned.ClientVersion != "0.164.0" || len(learned.Entries) != 1 {
		t.Fatalf("learned = %+v, want the new answer once the gap passed", learned)
	}
}

func TestDevyreCodexModels_ResolveAnUnknownModel(t *testing.T) {
	none := newFakeCodexModels()
	if none.learner().Resolve(context.Background(), "gpt-7-new") {
		t.Fatal("without a Codex account there is nothing to ask")
	}

	f := newFakeCodexModels("codex-a.json")
	l := f.learner()
	if l.Resolve(context.Background(), " ") {
		t.Fatal("no model, nothing to resolve")
	}
	if !l.Resolve(context.Background(), "gpt-6.1-terra") {
		t.Fatal("the first unknown model starts a lookup and waits for it")
	}
	if fetched, _ := f.snapshot(); len(fetched) != 1 || fetched[0] != "codex-a.json@"+codexaccountmodels.FloorClientVersion {
		t.Fatalf("fetched = %v, want one lookup for the floor version", fetched)
	}
	if l.Resolve(context.Background(), "gpt-nobody-serves") {
		t.Fatal("within the gap an unknown model starts no lookup")
	}
	f.advance(devyreCodexModelsRetryGap)
	if !l.Resolve(context.Background(), "gpt-nobody-serves") {
		t.Fatal("after the gap it asks again")
	}
	if fetched, _ := f.snapshot(); len(fetched) != 2 {
		t.Fatalf("fetched = %v", fetched)
	}
}

func TestDevyreCodexModels_OneLookupAtATime(t *testing.T) {
	f := newFakeCodexModels("codex-a.json")
	gate := make(chan struct{})
	f.gate = gate
	l := f.learner()

	var wg sync.WaitGroup
	results := make([]bool, 3)
	for i := range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i == 0 {
				l.Ensure(context.Background(), "0.163.0")
				results[i] = true
				return
			}
			results[i] = l.Resolve(context.Background(), "gpt-6.1-terra")
		}()
	}
	// Every caller is waiting on the one lookup before it is let through.
	deadline := time.Now().Add(5 * time.Second)
	for {
		fetched, _ := f.snapshot()
		if len(fetched) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("fetched = %v, want exactly one lookup", fetched)
		}
		time.Sleep(time.Millisecond)
	}
	close(gate)
	wg.Wait()
	if fetched, _ := f.snapshot(); len(fetched) != 1 {
		t.Fatalf("fetched = %v, want the callers to share one lookup", fetched)
	}
	for i, ok := range results {
		if !ok {
			t.Fatalf("caller %d did not see the lookup end", i)
		}
	}
}

func TestDevyreCodexModels_RemovedCredentialsAreForgotten(t *testing.T) {
	f := newFakeCodexModels("codex-a.json", "codex-b.json")
	l := f.learner()
	l.Ensure(context.Background(), "0.163.0")
	f.mu.Lock()
	f.credentials = f.credentials[:1]
	f.mu.Unlock()
	l.Ensure(context.Background(), "0.164.0")
	if _, ok := l.store.Get("codex-b.json"); ok {
		t.Fatal("a removed credential's answer is dropped")
	}
}

func TestDevyreWithAccountCodexModels(t *testing.T) {
	store := codexaccountmodels.Default()
	t.Cleanup(func() { store.Retain(nil) })
	image := internalregistry.WithCodexBuiltins(nil)[0]
	catalog := []*ModelInfo{
		{ID: "gpt-6.1-sol", DisplayName: "catalog's"},
		{ID: "gpt-6.1-terra", DisplayName: "the catalog's guess"},
		image,
	}
	if got := devyreWithAccountCodexModels("codex-none.json", catalog); len(got) != 3 {
		t.Fatalf("without an answer the catalog stands: %v", got)
	}
	store.Set("codex-empty.json", codexaccountmodels.Learned{ClientVersion: "0.163.0", Entries: []map[string]any{}})
	if got := devyreWithAccountCodexModels("codex-empty.json", catalog); len(got) != 3 {
		t.Fatalf("an answer that lists nothing changes nothing: %v", got)
	}
	store.Set("codex-a.json", codexaccountmodels.Learned{
		ClientVersion: "0.163.0",
		Entries: []map[string]any{
			{"slug": "GPT-6.1-SOL", "display_name": "OpenAI's", "supports_reasoning_effort_updates": true},
			{"slug": "gpt-7-from-openai", "display_name": "GPT 7"},
		},
	})
	got := devyreWithAccountCodexModels("codex-a.json", catalog)
	var ids []string
	for _, model := range got {
		ids = append(ids, model.ID)
	}
	if strings.Join(ids, ",") != "gpt-6.1-sol,"+image.ID+",gpt-7-from-openai" || got[0].DisplayName != "catalog's" {
		t.Fatalf("models = %v, want the catalog's listed one, the image model, the missing one added, and the catalog's guess OpenAI does not list gone", ids)
	}
	if !got[0].SupportConfigurationUpdate || catalog[0].SupportConfigurationUpdate {
		t.Fatal("the registered model must use the account capability without changing the plan")
	}
}

// Vivy's account (2026-11-09): a free plan, whose catalog tier listed
// gpt-6.1-terra, and OpenAI's own answer for it, which does not. Codex was
// offered the model and every turn on it failed upstream; now the account does
// not serve it, so routing refuses it at once and no list offers it.
func TestRegisterModelsForAuth_CodexFreePlanServesWhatOpenAIListsOnly(t *testing.T) {
	store := codexaccountmodels.Default()
	t.Cleanup(func() { store.Retain(nil) })
	service := &Service{cfg: &config.Config{}}
	auth := &coreauth.Auth{
		ID:         "codex-devyre-free.json",
		Provider:   "codex",
		Status:     coreauth.StatusActive,
		Attributes: map[string]string{"auth_kind": "oauth", "plan_type": "free"},
		Metadata:   map[string]any{"access_token": "token"},
	}
	registry := internalregistry.GetGlobalRegistry()
	registry.UnregisterClient(auth.ID)
	t.Cleanup(func() { registry.UnregisterClient(auth.ID) })
	served := func() map[string]bool {
		out := map[string]bool{}
		for _, info := range registry.GetModelsForClient(auth.ID) {
			if info != nil {
				out[info.ID] = true
			}
		}
		return out
	}

	// The catalog's guess for a free plan, as the remote catalog had it.
	internalregistry.GetGlobalRegistry().UnregisterClient(auth.ID)
	service.registerModelsForAuth(context.Background(), auth)
	before := served()

	store.Set(auth.ID, codexaccountmodels.Learned{
		ClientVersion: "0.163.0",
		Entries: []map[string]any{
			{"slug": "gpt-6-chat-thinking"}, {"slug": "gpt-reserve"}, {"slug": "gpt-6-luna"},
			{"slug": "gpt-5.6-terra"}, {"slug": "gpt-5.6-luna"}, {"slug": "codex-auto-review"},
		},
	})
	service.registerModelsForAuth(context.Background(), auth)
	after := served()
	listed := map[string]bool{
		"gpt-6-chat-thinking": true, "gpt-reserve": true, "gpt-6-luna": true,
		"gpt-5.6-terra": true, "gpt-5.6-luna": true, "codex-auto-review": true,
	}
	builtin := map[string]bool{}
	for _, image := range internalregistry.WithCodexBuiltins(nil) {
		builtin[image.ID] = true
	}
	dropped := 0
	for model := range before {
		if listed[model] || builtin[model] {
			continue
		}
		if after[model] {
			t.Fatalf("%s, the catalog's guess, is still served though OpenAI does not list it for the account", model)
		}
		dropped++
	}
	if dropped == 0 {
		t.Fatalf("the catalog's free tier %v had no model OpenAI does not list: the test proves nothing", before)
	}
	for _, model := range []string{"gpt-6-luna", "gpt-5.6-terra", "gpt-5.6-luna", "gpt-reserve"} {
		if !after[model] {
			t.Fatalf("%s, which OpenAI lists for the account, is not served: %v", model, after)
		}
	}
	for _, image := range internalregistry.WithCodexBuiltins(nil) {
		if before[image.ID] && !after[image.ID] {
			t.Fatalf("the image model %s went with the catalog's guesses", image.ID)
		}
	}
	if providers := util.GetProviderName("gpt-6.1-terra"); len(providers) != 0 {
		t.Fatalf("gpt-6.1-terra still routes to %v", providers)
	}
}

// Through the real registration: a model only OpenAI lists for the account is
// served by the account, and routing finds it.
func TestRegisterModelsForAuth_CodexAddsTheAccountsOwnModels(t *testing.T) {
	const model = "gpt-devyre-account-only"
	store := codexaccountmodels.Default()
	t.Cleanup(func() { store.Retain(nil) })
	service := &Service{cfg: &config.Config{}}
	auth := &coreauth.Auth{
		ID:         "codex-devyre-account.json",
		Provider:   "codex",
		Status:     coreauth.StatusActive,
		Attributes: map[string]string{"auth_kind": "oauth", "plan_type": "plus"},
		Metadata:   map[string]any{"access_token": "token"},
	}
	registry := internalregistry.GetGlobalRegistry()
	registry.UnregisterClient(auth.ID)
	t.Cleanup(func() { registry.UnregisterClient(auth.ID) })

	service.registerModelsForAuth(context.Background(), auth)
	if providers := util.GetProviderName(model); len(providers) != 0 {
		t.Fatalf("providers = %v before OpenAI was asked", providers)
	}

	store.Set(auth.ID, codexaccountmodels.Learned{
		ClientVersion: "0.163.0",
		Entries:       []map[string]any{{"slug": model, "display_name": "Account only"}},
	})
	service.registerModelsForAuth(context.Background(), auth)
	providers := util.GetProviderName(model)
	if len(providers) != 1 || providers[0] != "codex" {
		t.Fatalf("providers = %v, want codex", providers)
	}
	found := false
	for _, info := range registry.GetModelsForClient(auth.ID) {
		if info != nil && info.ID == model {
			found = true
		}
	}
	if !found {
		t.Fatal("the account's own model is registered for it")
	}
}

// A Codex credential is pending while it has no answer in this launch for the
// client's version, and is asked again soon.
func TestDevyreCodexModels_PendingForAClientVersionUntilEveryCredentialAnswered(t *testing.T) {
	f := newFakeCodexModels("codex-a.json")
	f.fail["codex-a.json"] = errors.New("codex account models: dial tcp: no such host")
	l := f.learner()
	l.Ensure(context.Background(), "0.172.0")
	if pending, retryIn := l.Pending("0.172.0"); !pending || retryIn > devyreCodexModelsPendingGap {
		t.Fatalf("pending=%v retryIn=%v", pending, retryIn)
	}
	f.advance(devyreCodexModelsPendingGap)
	f.mu.Lock()
	delete(f.fail, "codex-a.json")
	f.mu.Unlock()
	l.Ensure(context.Background(), "0.172.0")
	if pending, _ := l.Pending("0.172.0"); pending {
		t.Fatal("answered for the client's version: known")
	}
	// A newer client's version is not answered yet.
	if pending, _ := l.Pending("0.180.0"); !pending {
		t.Fatal("an answer for an older client says nothing of a newer one's models")
	}
	if pending, _ := l.Pending(""); pending {
		t.Fatal("any answer counts for no version")
	}
}

// A Codex credential's lookup refused for the credential (401, 403) answers only once the
// credential is known to be signed out; a refusal of the request (another 4xx) answers at once.
func TestDevyreCodexModels_ARefusedCredentialAnswersOnlyWhenSignedOut(t *testing.T) {
	signedOut := &coreauth.Error{Code: "unauthorized", Message: "signed out", HTTPStatus: 401}
	for _, tc := range []struct {
		status    int
		signedOut bool
		pending   bool
	}{{401, false, true}, {403, false, true}, {401, true, false}, {404, false, false}} {
		f := newFakeCodexModels("codex-a.json")
		if tc.signedOut {
			f.credentials[0].LastError = signedOut
		}
		f.fail["codex-a.json"] = &executor.DevyreModelListRefused{What: "codex account models: the catalog", Status: tc.status}
		l := f.learner()
		l.Ensure(context.Background(), "0.172.0")
		if pending, _ := l.Pending("0.172.0"); pending != tc.pending {
			t.Fatalf("status %d (signed out %v): pending=%v, want %v", tc.status, tc.signedOut, pending, tc.pending)
		}
	}
}

// devyreRefusedCodexWorld is two ChatGPT accounts, the second's catalog refused for good (a 404,
// counted as its answer): it stands on the catalog alone. Its trials and remote catalog are its own.
func devyreRefusedCodexWorld(t *testing.T, catalogLoading *bool) (*fakeCodexModels, *devyreCodexModelLearner) {
	t.Helper()
	f := newFakeCodexModels("codex-a.json", "codex-b.json")
	f.fail["codex-b.json"] = &executor.DevyreModelListRefused{What: "codex account models: the catalog", Status: 404}
	l := f.learner()
	l.trials = newDevyreCodexTrials()
	served := map[string]bool{"gpt-6.1-terra": true, "gpt-6.1-sol": true}
	l.served = func(model string) bool { return served[model] }
	l.catalogLoading = func() bool { return *catalogLoading }
	l.startedAt = f.now
	l.Ensure(context.Background(), "")
	idle(t, l)
	return f, l
}

func devyreCodexOnTrial(l *devyreCodexModelLearner, authID string) []string {
	var ids []string
	for _, info := range l.trials.infos(authID) {
		ids = append(ids, info.ID)
	}
	return ids
}

// Round 13 of Anvil's convenience audit, A/B's F2: a model of OpenAI's families no list names is
// sent, on trial, to the ChatGPT accounts whose list OpenAI refuses, and OpenAI's answer decides, as
// Anthropic's does for Claude's; never to one whose list OpenAI shows, nor for another family's
// model, nor one a registration serves. Before, such an account stood on the catalog alone, and a
// model the catalog lacks was refused as unknown for good ("Choose another model").
func TestDevyreCodexModels_AModelNoListNamesGoesOnTrialWhereTheListIsRefused(t *testing.T) {
	loading := false
	f, l := devyreRefusedCodexWorld(t, &loading)
	if pending, _ := l.Pending(""); pending {
		t.Fatal("both accounts answered, and no remote catalog is on its way")
	}
	if !l.Resolve(context.Background(), "gpt-6.2-sol") {
		t.Fatal("a model of OpenAI's no list names is not sent to the account whose list is refused")
	}
	if got := devyreCodexOnTrial(l, "codex-b.json"); len(got) != 1 || got[0] != "gpt-6.2-sol" {
		t.Fatalf("on trial for the refused account: %v", got)
	}
	if got := devyreCodexOnTrial(l, "codex-a.json"); len(got) != 0 {
		t.Fatalf("on trial for the account whose list OpenAI shows: %v", got)
	}
	if _, registered := f.snapshot(); registered[len(registered)-1] != "codex-b.json" {
		t.Fatalf("registered %v, want the refused account's models again", registered)
	}
	if l.Resolve(context.Background(), "claude-fable-6-0") || l.Resolve(context.Background(), "gpt-6.1-terra") {
		t.Fatal("a model not OpenAI's, or one served, went on trial")
	}
	// OpenAI serves it: kept. OpenAI refuses another for a ChatGPT account: taken back, the
	// request's own answer, and not sent on trial again for the lists' life.
	result := l.devyreTrialResult(context.Background(), coreauth.Result{AuthID: "codex-b.json", Provider: "codex", RouteModel: "gpt-6.2-sol", Success: true})
	if !result.Success || len(devyreCodexOnTrial(l, "codex-b.json")) != 1 {
		t.Fatal("a model OpenAI served on trial was taken back")
	}
	l.Resolve(context.Background(), "gpt-6.2-astra")
	refused := l.devyreTrialResult(context.Background(), coreauth.Result{AuthID: "codex-b.json", Provider: "codex", RouteModel: "gpt-6.2-astra(high)",
		Error: &coreauth.Error{HTTPStatus: 400, Message: `{"detail":"The 'gpt-6.2-astra' model is not supported when using Codex with a ChatGPT account."}`}})
	if refused.Error == nil || !refused.Error.IsRequestScoped() {
		t.Fatalf("OpenAI's refusal on trial: %+v, want the request's own answer", refused.Error)
	}
	if got := devyreCodexOnTrial(l, "codex-b.json"); len(got) != 1 || got[0] != "gpt-6.2-sol" {
		t.Fatalf("on trial after the refusal: %v, want the refused model taken back", got)
	}
	if l.Resolve(context.Background(), "gpt-6.2-astra") {
		t.Fatal("a model OpenAI refused everywhere it was sent went on trial again within the lists' life")
	}
	f.advance(devyreCodexModelsTTL)
	if !l.Resolve(context.Background(), "gpt-6.2-astra") {
		t.Fatal("past the lists' life it is not sent on trial again")
	}
	// A 400 of another kind is the request's fault, and takes nothing back.
	other := l.devyreTrialResult(context.Background(), coreauth.Result{AuthID: "codex-b.json", Provider: "codex", RouteModel: "gpt-6.2-astra",
		Error: &coreauth.Error{HTTPStatus: 400, Message: `{"detail":"Unsupported parameter: 'temperature'"}`}})
	if other.Error.IsRequestScoped() || len(devyreCodexOnTrial(l, "codex-b.json")) != 2 {
		t.Fatalf("a 400 that says nothing of the model took it back: %+v %v", other.Error, devyreCodexOnTrial(l, "codex-b.json"))
	}
}

// A credential that stands on the catalog alone keeps the lists pending while the remote catalog is
// on its way, as long as the backstop at most: a model the remote catalog lists is refused as
// passing meanwhile, never as unknown, and goes on trial only once it landed or the wait ran out.
func TestDevyreCodexModels_ACredentialOnTheCatalogWaitsForTheRemoteCatalog(t *testing.T) {
	loading := true
	f, l := devyreRefusedCodexWorld(t, &loading)
	pending, retryIn := l.Pending("")
	if !pending || retryIn > devyreCodexCatalogLook || retryIn < time.Second {
		t.Fatalf("pending=%v retryIn=%v, want pending while the remote catalog is on its way", pending, retryIn)
	}
	if l.Resolve(context.Background(), "gpt-6.2-sol") || len(devyreCodexOnTrial(l, "codex-b.json")) != 0 {
		t.Fatal("a model went on trial while the remote catalog was on its way")
	}
	// Landed: known, and a model it does not list either goes on trial.
	loading = false
	if pending, _ := l.Pending(""); pending {
		t.Fatal("pending once the remote catalog landed")
	}
	if !l.Resolve(context.Background(), "gpt-6.2-sol") {
		t.Fatal("not sent on trial once the remote catalog landed")
	}
	// One that never lands is waited for as long as the backstop at most.
	loading = true
	f.advance(devyreCodexCatalogWait)
	if pending, _ := l.Pending(""); pending {
		t.Fatal("pending past the wait's bound")
	}
	// Every account's list shown: nothing waits for the remote catalog.
	shown := newFakeCodexModels("codex-a.json")
	ls := shown.learner()
	ls.catalogLoading = func() bool { return true }
	ls.startedAt = shown.now
	ls.Ensure(context.Background(), "")
	idle(t, ls)
	if pending, _ := ls.Pending(""); pending {
		t.Fatal("an account whose list OpenAI shows waits for the remote catalog")
	}
}

// A model on trial is registered for its credential beside the catalog; a credential whose list
// OpenAI shows decides by it alone.
func TestDevyreWithAccountCodexModelsAddsTheModelsOnTrial(t *testing.T) {
	t.Cleanup(func() { devyreCodexTrials.retain(map[string]struct{}{}) })
	devyreCodexTrials.send("gpt-6.2-sol", []*coreauth.Auth{{ID: "codex-trial.json"}}, time.Now())
	models := devyreWithAccountCodexModels("codex-trial.json", []*ModelInfo{{ID: "gpt-6.1-terra"}})
	if len(models) != 2 || models[1].ID != "gpt-6.2-sol" {
		t.Fatalf("models %+v, want the catalog's and the one on trial", models)
	}
	if others := devyreWithAccountCodexModels("codex-other.json", nil); len(others) != 0 {
		t.Fatalf("another credential's models %+v", others)
	}
}

// What of a failed request on trial is OpenAI not serving the model to the account.
func TestDevyreCodexModelRefused(t *testing.T) {
	for _, tc := range []struct {
		status  int
		message string
		want    bool
	}{
		{400, `{"detail":"The 'gpt-6.2-astra' model is not supported when using Codex with a ChatGPT account."}`, true},
		{400, `{"error":{"code":"model_not_found","message":"The model does not exist"}}`, true},
		{404, `{"error":{"type":"invalid_request_error","code":"model_not_found","message":"The model gpt-6.2-astra does not exist"}}`, true},
		{400, `{"detail":"The 'gpt-6.1-terra' model is not supported when using Codex with a ChatGPT account."}`, false},
		{400, `{"detail":"Unsupported parameter: 'temperature'"}`, false},
		// The round's review: OpenAI words a parameter or a tool it refuses for the model alike.
		{400, `{"error":{"message":"Unsupported value: 'low' is not supported with the 'gpt-6.2-astra' model. Supported values are: 'medium'.","type":"invalid_request_error","param":"reasoning.effort","code":"unsupported_value"}}`, false},
		{400, `{"error":{"message":"The 'web_search' tool is not supported with the 'gpt-6.2-astra' model.","type":"invalid_request_error","code":null}}`, false},
		{404, `{"detail":"Not Found"}`, false},
		{401, `{"detail":"gpt-6.2-astra not found"}`, false},
		{429, `{"detail":"gpt-6.2-astra rate limited"}`, false},
	} {
		if got := devyreCodexModelRefused(&coreauth.Error{HTTPStatus: tc.status, Message: tc.message}, "gpt-6.2-astra(high)"); got != tc.want {
			t.Fatalf("%d %s: %v, want %v", tc.status, tc.message, got, tc.want)
		}
	}
}
