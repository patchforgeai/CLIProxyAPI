package cliproxy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeaccountmodels"
	internalregistry "github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// fakeClaudeModels is a learner's world: credentials, a clock, and Anthropic.
type fakeClaudeModels struct {
	mu          sync.Mutex
	now         time.Time
	credentials []*coreauth.Auth
	// pages by credential ID and after_id: a page body.
	pages map[string]map[string]string
	fail  map[string]error
	// gate, when set, holds every lookup until it is closed.
	gate       chan struct{}
	fetched    []string // "<auth>@<after_id>"
	registered []string
}

func newFakeClaudeModels(ids ...string) *fakeClaudeModels {
	f := &fakeClaudeModels{now: time.Unix(1_800_000_000, 0), pages: map[string]map[string]string{}, fail: map[string]error{}}
	for _, id := range ids {
		f.credentials = append(f.credentials, &coreauth.Auth{ID: id, Provider: "claude"})
		f.pages[id] = map[string]string{"": `{"data":[{"id":"claude-fable-5-2"},{"id":"claude-opus-5-5"}],"has_more":false}`}
	}
	return f
}

func (f *fakeClaudeModels) learner() *devyreClaudeModelLearner {
	l := newDevyreClaudeModelLearner(nil)
	l.store = claudeaccountmodels.NewStore()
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
	l.fetch = func(ctx context.Context, auth *coreauth.Auth, afterID string) ([]byte, error) {
		f.mu.Lock()
		gate := f.gate
		f.fetched = append(f.fetched, auth.ID+"@"+afterID)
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
		return []byte(f.pages[auth.ID][afterID]), nil
	}
	l.register = func(auth *coreauth.Auth) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.registered = append(f.registered, auth.ID)
	}
	return l
}

func (f *fakeClaudeModels) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
}

func (f *fakeClaudeModels) snapshot() (fetched, registered []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.fetched...), append([]string(nil), f.registered...)
}

func idleClaude(t *testing.T, l *devyreClaudeModelLearner) {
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

func TestDevyreClaudeModels_EnsureLearnsBeforeTheListIsAnswered(t *testing.T) {
	f := newFakeClaudeModels("claude-a.json", "claude-b.json")
	l := f.learner()

	l.Ensure(context.Background())
	fetched, registered := f.snapshot()
	if len(fetched) != 2 || len(registered) != 2 {
		t.Fatalf("fetched=%v registered=%v, want both credentials asked and registered before Ensure returned", fetched, registered)
	}
	learned, ok := l.store.Get("claude-a.json")
	if !ok || strings.Join(learned.IDs(), ",") != "claude-fable-5-2,claude-opus-5-5" {
		t.Fatalf("learned = %+v", learned)
	}

	// Answered and fresh: nothing is asked again.
	l.Ensure(context.Background())
	if fetched, _ := f.snapshot(); len(fetched) != 2 {
		t.Fatalf("fetched = %v, want no new lookup", fetched)
	}
}

func TestDevyreClaudeModels_ReadsEveryPage(t *testing.T) {
	f := newFakeClaudeModels("claude-a.json")
	f.pages["claude-a.json"] = map[string]string{
		"":                 `{"data":[{"id":"claude-fable-5-2"}],"has_more":true,"last_id":"claude-fable-5-2"}`,
		"claude-fable-5-2": `{"data":[{"id":"claude-opus-5-5"}],"has_more":false,"last_id":"claude-opus-5-5"}`,
	}
	l := f.learner()
	l.Ensure(context.Background())
	fetched, _ := f.snapshot()
	if strings.Join(fetched, ",") != "claude-a.json@,claude-a.json@claude-fable-5-2" {
		t.Fatalf("fetched = %v, want both pages", fetched)
	}
	if learned, _ := l.store.Get("claude-a.json"); strings.Join(learned.IDs(), ",") != "claude-fable-5-2,claude-opus-5-5" {
		t.Fatalf("learned = %v", learned.IDs())
	}
}

func TestDevyreClaudeModels_StaleAnswersRefreshBehindTheList(t *testing.T) {
	f := newFakeClaudeModels("claude-a.json")
	l := f.learner()
	l.Ensure(context.Background())

	f.advance(devyreClaudeModelsTTL)
	gate := make(chan struct{})
	f.mu.Lock()
	f.gate = gate
	f.pages["claude-a.json"][""] = `{"data":[{"id":"claude-fable-5-2"},{"id":"claude-opus-6"}],"has_more":false}`
	f.mu.Unlock()

	returned := make(chan struct{})
	go func() {
		l.Ensure(context.Background())
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("a stale answer must not hold the model list")
	}
	close(gate)
	idleClaude(t, l)
	learned, _ := l.store.Get("claude-a.json")
	if strings.Join(learned.IDs(), ",") != "claude-fable-5-2,claude-opus-6" {
		t.Fatalf("learned = %v, want the refreshed answer", learned.IDs())
	}
	if _, registered := f.snapshot(); len(registered) != 2 {
		t.Fatalf("registered = %v, want the changed credential registered again", registered)
	}
}

// A list asked fresh (Anvil's menu opening) has Anthropic asked again and waits
// for its answer, at most once a minute, as Codex's does.
func TestDevyreClaudeModels_AListAskedFreshAsksAnthropicAgain(t *testing.T) {
	f := newFakeClaudeModels("claude-a.json")
	l := f.learner()
	l.Ensure(context.Background())
	f.mu.Lock()
	f.pages["claude-a.json"][""] = `{"data":[{"id":"claude-opus-6"},{"id":"claude-fable-5-2"}],"has_more":false}`
	f.mu.Unlock()

	f.advance(devyreClaudeModelsFreshGap - time.Second)
	l.Refresh(context.Background())
	if fetched, _ := f.snapshot(); len(fetched) != 1 {
		t.Fatalf("fetched = %v, want no lookup within a minute of the last", fetched)
	}

	f.advance(time.Second)
	l.Refresh(context.Background())
	fetched, registered := f.snapshot()
	if len(fetched) != 2 {
		t.Fatalf("fetched = %v, want Anthropic asked again", fetched)
	}
	learned, _ := l.store.Get("claude-a.json")
	if strings.Join(learned.IDs(), ",") != "claude-opus-6,claude-fable-5-2" {
		t.Fatalf("learned = %v, want Anthropic's new answer before Refresh returned", learned.IDs())
	}
	if len(registered) != 2 {
		t.Fatalf("registered = %v, want the changed credential registered again", registered)
	}
}

func TestDevyreClaudeModels_AFailedLookupKeepsWhatItHad(t *testing.T) {
	f := newFakeClaudeModels("claude-a.json", "claude-b.json")
	l := f.learner()
	l.Ensure(context.Background())

	f.advance(devyreClaudeModelsTTL)
	f.mu.Lock()
	f.fail["claude-a.json"] = errors.New("the list answered 401")
	f.pages["claude-b.json"][""] = `not json`
	f.mu.Unlock()
	l.Ensure(context.Background())
	idleClaude(t, l)
	for _, id := range []string{"claude-a.json", "claude-b.json"} {
		if learned, ok := l.store.Get(id); !ok || len(learned.Entries) != 2 {
			t.Fatalf("%s learned = %+v, want the earlier answer kept", id, learned)
		}
	}

	// A credential that never answered is not waited for again within the gap.
	g := newFakeClaudeModels("claude-c.json")
	g.fail["claude-c.json"] = errors.New("down")
	lc := g.learner()
	lc.Ensure(context.Background())
	before, _ := g.snapshot()
	lc.Ensure(context.Background())
	if after, _ := g.snapshot(); len(after) != len(before) {
		t.Fatalf("fetched %v after %v, want no lookup while the failure is recent", after, before)
	}
	g.advance(devyreClaudeModelsRetryGap)
	g.mu.Lock()
	delete(g.fail, "claude-c.json")
	g.mu.Unlock()
	lc.Ensure(context.Background())
	if learned, ok := lc.store.Get("claude-c.json"); !ok || len(learned.Entries) != 2 {
		t.Fatalf("learned = %+v, want the answer once the gap passed", learned)
	}
}

func TestDevyreClaudeModels_ResolveAnUnknownModel(t *testing.T) {
	if newFakeClaudeModels().learner().Resolve(context.Background(), "claude-fable-5-2") {
		t.Fatal("without a Claude account there is nothing to ask")
	}
	f := newFakeClaudeModels("claude-a.json")
	l := f.learner()
	if l.Resolve(context.Background(), " ") {
		t.Fatal("no model, nothing to resolve")
	}
	if !l.Resolve(context.Background(), "claude-fable-5-2") {
		t.Fatal("the first unknown model starts a lookup and waits for it")
	}
	if l.Resolve(context.Background(), "claude-nobody-serves") {
		t.Fatal("within the gap an unknown model starts no lookup")
	}
	f.advance(devyreClaudeModelsRetryGap)
	if !l.Resolve(context.Background(), "claude-nobody-serves") {
		t.Fatal("after the gap it asks again")
	}
	if fetched, _ := f.snapshot(); len(fetched) != 2 {
		t.Fatalf("fetched = %v", fetched)
	}
}

func TestDevyreClaudeModels_OneLookupAtATime(t *testing.T) {
	f := newFakeClaudeModels("claude-a.json")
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
				l.Ensure(context.Background())
				results[i] = true
				return
			}
			results[i] = l.Resolve(context.Background(), "claude-fable-5-2")
		}()
	}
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

func TestDevyreClaudeModels_RemovedCredentialsAreForgotten(t *testing.T) {
	f := newFakeClaudeModels("claude-a.json", "claude-b.json")
	l := f.learner()
	l.Ensure(context.Background())
	f.mu.Lock()
	f.credentials = f.credentials[:1]
	f.mu.Unlock()
	f.advance(devyreClaudeModelsTTL)
	l.Ensure(context.Background())
	idleClaude(t, l)
	if _, ok := l.store.Get("claude-b.json"); ok {
		t.Fatal("a removed credential's answer is dropped")
	}
}

func TestDevyreAsksAnthropicForModels(t *testing.T) {
	for _, tc := range []struct {
		auth *coreauth.Auth
		want bool
	}{
		{&coreauth.Auth{ID: "sub.json", Provider: "claude"}, true},
		{&coreauth.Auth{ID: "key", Provider: "claude", Attributes: map[string]string{"api_key": "k", "base_url": "https://api.anthropic.com"}}, true},
		{&coreauth.Auth{ID: "gateway", Provider: "claude", Attributes: map[string]string{"api_key": "k", "base_url": "https://gateway.example"}}, false},
		{&coreauth.Auth{ID: "off.json", Provider: "claude", Disabled: true}, false},
		{&coreauth.Auth{ID: "codex.json", Provider: "codex"}, false},
		{nil, false},
	} {
		if got := devyreAsksAnthropicForModels(tc.auth); got != tc.want {
			t.Fatalf("%+v: got %v, want %v", tc.auth, got, tc.want)
		}
	}
}

func TestDevyreWithAccountClaudeModels(t *testing.T) {
	store := claudeaccountmodels.Default()
	t.Cleanup(func() { store.Retain(nil) })
	catalog := []*ModelInfo{
		{ID: "claude-opus-5-5", DisplayName: "catalog's"},
		{ID: "claude-haiku-4-5-20251001", DisplayName: "a dated name"},
	}
	if got := devyreWithAccountClaudeModels("claude-none.json", catalog); len(got) != 2 {
		t.Fatalf("without an answer the catalog stands: %v", got)
	}
	store.Set("claude-a.json", claudeaccountmodels.Learned{Entries: []claudeaccountmodels.Entry{
		{ID: "CLAUDE-OPUS-5-5", DisplayName: "Anthropic's"},
		{ID: "claude-devyre-fable-9-9", DisplayName: "Claude Devyre Fable 9.9"},
	}})
	got := devyreWithAccountClaudeModels("claude-a.json", catalog)
	var ids []string
	for _, model := range got {
		ids = append(ids, model.ID)
	}
	if strings.Join(ids, ",") != "claude-opus-5-5,claude-haiku-4-5-20251001,claude-devyre-fable-9-9" || got[0].DisplayName != "catalog's" {
		t.Fatalf("models = %v, want the catalog kept whole and the missing one added", ids)
	}
}

// Through the real registration: a model only Anthropic lists for the account
// is served by the account, routing finds it, and the Claude model list shows
// it with Anthropic's name and context window.
func TestRegisterModelsForAuth_ClaudeAddsTheAccountsOwnModels(t *testing.T) {
	const model = "claude-devyre-account-only-9-9"
	store := claudeaccountmodels.Default()
	t.Cleanup(func() { store.Retain(nil) })
	service := &Service{cfg: &config.Config{}}
	auth := &coreauth.Auth{
		ID:         "claude-devyre-account.json",
		Provider:   "claude",
		Status:     coreauth.StatusActive,
		Attributes: map[string]string{"auth_kind": "oauth"},
		Metadata:   map[string]any{"access_token": "token"},
	}
	registry := internalregistry.GetGlobalRegistry()
	registry.UnregisterClient(auth.ID)
	t.Cleanup(func() { registry.UnregisterClient(auth.ID) })

	service.registerModelsForAuth(context.Background(), auth)
	if providers := util.GetProviderName(model); len(providers) != 0 {
		t.Fatalf("providers = %v before Anthropic was asked", providers)
	}
	before := len(registry.GetModelsForClient(auth.ID))

	store.Set(auth.ID, claudeaccountmodels.Learned{Entries: []claudeaccountmodels.Entry{{
		ID: model, DisplayName: "Claude Account Only 9.9", MaxInputTokens: 1_000_000, MaxTokens: 128_000,
	}}})
	service.registerModelsForAuth(context.Background(), auth)
	providers := util.GetProviderName(model)
	if len(providers) != 1 || providers[0] != "claude" {
		t.Fatalf("providers = %v, want claude", providers)
	}
	served := registry.GetModelsForClient(auth.ID)
	if len(served) != before+1 {
		t.Fatalf("served %d models, want the catalog's %d and the account's own", len(served), before)
	}
	found := false
	for _, entry := range registry.GetAvailableModels("claude") {
		if entry["id"] == model {
			found = true
			if entry["display_name"] != "Claude Account Only 9.9" {
				t.Fatalf("entry = %v", entry)
			}
		}
	}
	if !found {
		t.Fatal("the Claude model list does not show the account's own model")
	}
}

// A credential is pending while it has no answer in this launch (its lookups
// failed or none ran), and stops being pending once it answers, or once
// Anthropic refuses it in a way asking again cannot change.
func TestDevyreClaudeModels_PendingUntilEveryCredentialAnswered(t *testing.T) {
	f := newFakeClaudeModels("claude-a.json", "claude-b.json")
	f.fail["claude-b.json"] = errors.New("claude account models: dial tcp: lookup api.anthropic.com: no such host")
	l := f.learner()
	if pending, _ := l.Pending(); !pending {
		t.Fatal("before any lookup, every credential is pending")
	}
	l.Ensure(context.Background())
	pending, retryIn := l.Pending()
	if !pending || retryIn < time.Second || retryIn > devyreClaudeModelsPendingGap {
		t.Fatalf("pending=%v retryIn=%v, want pending with the next look within the pending gap", pending, retryIn)
	}
	// Asked again on the next list once the pending gap has passed, not a minute later.
	f.advance(devyreClaudeModelsPendingGap)
	f.mu.Lock()
	delete(f.fail, "claude-b.json")
	f.mu.Unlock()
	l.Ensure(context.Background())
	if pending, _ := l.Pending(); pending {
		t.Fatal("every credential answered: the list is known")
	}
}

func TestDevyreClaudeModels_ADefinitiveRefusalIsAnAnswerAPassingOneIsNot(t *testing.T) {
	// A refused credential (401, 403) answers only when it is known to be signed out: on
	// 2026-11-27 every lookup at a router's start answered 401 while requests on the same tokens
	// worked seconds later (the second attack on the start race).
	signedOut := &coreauth.Error{Code: "unauthorized", Message: "signed out", HTTPStatus: 401}
	for _, tc := range []struct {
		status    int
		signedOut bool
		pending   bool
	}{
		{401, false, true}, {403, false, true}, {401, true, false}, {403, true, false},
		{404, false, false}, {400, false, false}, {408, false, true}, {429, false, true},
		{500, false, true}, {503, false, true},
	} {
		f := newFakeClaudeModels("claude-a.json")
		if tc.signedOut {
			f.credentials[0].LastError = signedOut
		}
		f.fail["claude-a.json"] = fmt.Errorf("claude account models: %w", &executor.DevyreModelListRefused{What: "claude account models: the list", Status: tc.status})
		l := f.learner()
		l.Ensure(context.Background())
		if pending, _ := l.Pending(); pending != tc.pending {
			t.Fatalf("status %d (signed out %v): pending=%v, want %v", tc.status, tc.signedOut, pending, tc.pending)
		}
		if !tc.pending {
			if learned, ok := l.store.Get("claude-a.json"); !ok || len(learned.Entries) != 0 {
				t.Fatalf("status %d: learned=%+v ok=%v, want an empty answer", tc.status, learned, ok)
			}
		}
	}
	// One that answered before keeps that answer through a refusal.
	f := newFakeClaudeModels("claude-a.json")
	l := f.learner()
	l.Ensure(context.Background())
	f.advance(devyreClaudeModelsTTL)
	f.mu.Lock()
	f.fail["claude-a.json"] = &executor.DevyreModelListRefused{What: "claude account models: the list", Status: 403}
	f.mu.Unlock()
	l.Ensure(context.Background())
	idleClaude(t, l)
	if learned, _ := l.store.Get("claude-a.json"); len(learned.Entries) != 2 {
		t.Fatalf("learned = %+v, want the earlier answer kept", learned)
	}
}

// Anvil's round 3 audit (F5): one Claude account's model list answered 403 on every lookup while
// its requests worked, and kept Claude's lists not known for the whole launch. A list forbidden to
// a credential whose requests have succeeded in this launch is its answer: no list of its own.
func TestDevyreClaudeModels_AListForbiddenToACredentialThatServesIsItsAnswer(t *testing.T) {
	forbidden := fmt.Errorf("claude account models: %w", &executor.DevyreModelListRefused{What: "claude account models: the list", Status: 403})
	f := newFakeClaudeModels("claude-a.json", "claude-b.json")
	f.fail["claude-b.json"] = forbidden
	l := f.learner()
	l.Ensure(context.Background())
	if pending, _ := l.Pending(); !pending {
		t.Fatal("a 403 from a credential that has served nothing yet is no answer")
	}
	// A request through it succeeds: its next lookup's 403 is its answer.
	f.mu.Lock()
	f.credentials[1].Success = 1
	f.mu.Unlock()
	f.advance(devyreClaudeModelsPendingGap)
	l.Ensure(context.Background())
	idleClaude(t, l)
	if pending, _ := l.Pending(); pending {
		t.Fatal("the credential that serves and may not read its list has answered: the lists are known")
	}
	if learned, ok := l.store.Get("claude-b.json"); !ok || len(learned.Entries) != 0 {
		t.Fatalf("learned=%+v ok=%v, want an empty answer", learned, ok)
	}
	// A 401 of a credential that served is its answer too (round 12 of Anvil's convenience audit,
	// A/B's F2: a Claude list refused 401 while its requests worked kept Claude's lists not known
	// for the whole launch).
	f2 := newFakeClaudeModels("claude-a.json")
	f2.credentials[0].Success = 3
	f2.fail["claude-a.json"] = fmt.Errorf("claude account models: %w", &executor.DevyreModelListRefused{What: "claude account models: the list", Status: 401})
	l2 := f2.learner()
	l2.Ensure(context.Background())
	if pending, _ := l2.Pending(); pending {
		t.Fatal("a 401 of a credential whose requests work is no answer")
	}
	if !l2.listRefused("claude-a.json") {
		t.Fatal("a credential whose list is refused 401 is sent no model on trial")
	}
}

// The F5 account of Anvil's round 3 audit answered 403 to every lookup from 2026-11-26 on and may
// never serve a request: its 403 from the first lookup on, again once the backstop has passed, is
// its answer, and a 401 so too (round 12 of Anvil's convenience audit, A/B's F2: no credential is
// pending for a whole launch). Not a refusal that did not start at the first lookup.
func TestDevyreClaudeModels_AListForbiddenFromTheFirstLookupAcrossTheBackstopIsItsAnswer(t *testing.T) {
	refusal := func(status int) error {
		return fmt.Errorf("claude account models: %w", &executor.DevyreModelListRefused{What: "claude account models: the list", Status: status})
	}
	// Asked at the start, then every pending gap, until past the backstop.
	lookAcross := func(f *fakeClaudeModels, l *devyreClaudeModelLearner) {
		for elapsed := time.Duration(0); elapsed <= handlers.ModelsKnownBackstop; elapsed += devyreClaudeModelsPendingGap {
			l.Ensure(context.Background())
			idleClaude(t, l)
			f.advance(devyreClaudeModelsPendingGap)
		}
		l.Ensure(context.Background())
		idleClaude(t, l)
	}

	f := newFakeClaudeModels("claude-a.json", "claude-b.json")
	f.fail["claude-b.json"] = refusal(403)
	l := f.learner()
	l.Ensure(context.Background())
	idleClaude(t, l)
	if pending, _ := l.Pending(); !pending {
		t.Fatal("a 403 at the first lookup alone is no answer")
	}
	lookAcross(f, l)
	if pending, _ := l.Pending(); pending {
		t.Fatal("forbidden from the first lookup across the backstop: answered, the lists known")
	}
	if learned, ok := l.store.Get("claude-b.json"); !ok || len(learned.Entries) != 0 {
		t.Fatalf("learned=%+v ok=%v, want an empty answer", learned, ok)
	}

	// A 401 across the backstop is an answer too.
	f401 := newFakeClaudeModels("claude-a.json")
	f401.fail["claude-a.json"] = refusal(401)
	l401 := f401.learner()
	l401.Ensure(context.Background())
	idleClaude(t, l401)
	if pending, _ := l401.Pending(); !pending {
		t.Fatal("a 401 at the first lookup alone is no answer")
	}
	lookAcross(f401, l401)
	if pending, _ := l401.Pending(); pending {
		t.Fatal("refused 401 from the first lookup across the backstop: still pending")
	}

	// A 403 that did not start at the first lookup (a network failure first) stays no answer.
	late := newFakeClaudeModels("claude-a.json")
	late.fail["claude-a.json"] = errors.New("claude account models: dial tcp: no such host")
	lateL := late.learner()
	lateL.Ensure(context.Background())
	idleClaude(t, lateL)
	late.mu.Lock()
	late.fail["claude-a.json"] = refusal(403)
	late.mu.Unlock()
	lookAcross(late, lateL)
	if pending, _ := lateL.Pending(); !pending {
		t.Fatal("a 403 that did not start at the first lookup is no answer")
	}
}

func TestDevyreClaudeModels_ResolveLooksAgainSoonWhileACredentialIsPending(t *testing.T) {
	f := newFakeClaudeModels("claude-a.json")
	f.fail["claude-a.json"] = errors.New("claude account models: dial tcp: no such host")
	l := f.learner()
	if !l.Resolve(context.Background(), "claude-fable-5-2") {
		t.Fatal("the first unknown model starts a lookup and waits for it")
	}
	if l.Resolve(context.Background(), "claude-fable-5-2") {
		t.Fatal("within the pending gap no lookup starts")
	}
	f.advance(devyreClaudeModelsPendingGap)
	if !l.Resolve(context.Background(), "claude-fable-5-2") {
		t.Fatal("once the pending gap passed it looks again, not a minute later")
	}
	if fetched, _ := f.snapshot(); len(fetched) != 2 {
		t.Fatalf("fetched = %v", fetched)
	}
}

// devyreForbiddenWorld is two Claude accounts, the second's list forbidden for good (it served a
// request, so its 403 is its answer), with trials of their own.
func devyreForbiddenWorld(t *testing.T) (*fakeClaudeModels, *devyreClaudeModelLearner, map[string]bool) {
	t.Helper()
	f := newFakeClaudeModels("claude-a.json", "claude-b.json")
	f.credentials[1].Success = 1
	f.fail["claude-b.json"] = fmt.Errorf("claude account models: %w", &executor.DevyreModelListRefused{What: "claude account models: the list", Status: 403})
	l := f.learner()
	l.trials = newDevyreClaudeTrials()
	served := map[string]bool{"claude-fable-5-2": true, "claude-opus-5-5": true}
	l.served = func(model string) bool { return served[model] }
	l.Ensure(context.Background())
	idleClaude(t, l)
	if pending, _ := l.Pending(); pending {
		t.Fatal("both accounts answered")
	}
	return f, l, served
}

func devyreOnTrial(l *devyreClaudeModelLearner, authID string) []string {
	var ids []string
	for _, info := range l.trials.infos(authID) {
		ids = append(ids, info.ID)
	}
	return ids
}

// Round 5 of Anvil's convenience audit, finding 3: a Claude model no list names is sent, on trial,
// to the accounts whose list Anthropic forbids, and Anthropic's answer decides; never to one whose
// list it shows, nor while a list is pending, nor for another provider's model.
func TestDevyreClaudeModels_AModelNoListNamesGoesOnTrialWhereTheListIsForbidden(t *testing.T) {
	f, l, served := devyreForbiddenWorld(t)
	if !l.Resolve(context.Background(), "claude-fable-6-0") {
		t.Fatal("a Claude model no list names is not sent to the account whose list is forbidden")
	}
	if got := devyreOnTrial(l, "claude-b.json"); len(got) != 1 || got[0] != "claude-fable-6-0" {
		t.Fatalf("on trial for the forbidden account: %v", got)
	}
	if got := devyreOnTrial(l, "claude-a.json"); len(got) != 0 {
		t.Fatalf("on trial for the account whose list Anthropic shows: %v", got)
	}
	if _, registered := f.snapshot(); registered[len(registered)-1] != "claude-b.json" {
		t.Fatalf("registered %v, want the forbidden account's models again", registered)
	}
	// Another provider's model, and one a registration serves, are not.
	if l.Resolve(context.Background(), "gpt-devyre-not-listed") || l.Resolve(context.Background(), "claude-opus-5-5") {
		t.Fatal("a model not Claude's, or one served, went on trial")
	}
	_ = served
	// Anthropic serves it: kept. Anthropic answers 404 for another: taken back, the request's own
	// answer, and not sent on trial again for the lists' life.
	result := l.devyreTrialResult(context.Background(), coreauth.Result{AuthID: "claude-b.json", Provider: "claude", RouteModel: "claude-fable-6-0", Success: true})
	if !result.Success || len(devyreOnTrial(l, "claude-b.json")) != 1 {
		t.Fatal("a model Anthropic served on trial was taken back")
	}
	l.Resolve(context.Background(), "claude-nobody-serves")
	refused := l.devyreTrialResult(context.Background(), coreauth.Result{AuthID: "claude-b.json", Provider: "claude", RouteModel: "claude-nobody-serves(high)",
		Error: &coreauth.Error{HTTPStatus: 404, Message: `{"type":"error","error":{"type":"not_found_error","message":"model: claude-nobody-serves"}}`}})
	if refused.Error == nil || !refused.Error.IsRequestScoped() {
		t.Fatalf("a 404 on trial: %+v, want the request's own answer", refused.Error)
	}
	if got := devyreOnTrial(l, "claude-b.json"); len(got) != 1 || got[0] != "claude-fable-6-0" {
		t.Fatalf("on trial after the 404: %v, want the refused model taken back", got)
	}
	if l.Resolve(context.Background(), "claude-nobody-serves") {
		t.Fatal("a model Anthropic refused everywhere it was sent went on trial again within the lists' life")
	}
	f.advance(devyreClaudeModelsTTL)
	if !l.Resolve(context.Background(), "claude-nobody-serves") {
		t.Fatal("past the lists' life it is not sent on trial again")
	}
	// Another credential's 404, or another model's, takes nothing back.
	if other := l.devyreTrialResult(context.Background(), coreauth.Result{AuthID: "claude-a.json", Provider: "claude", RouteModel: "claude-fable-6-0",
		Error: &coreauth.Error{HTTPStatus: 404}}); other.Error.IsRequestScoped() {
		t.Fatal("a 404 of a credential the model is not on trial for is spared")
	}
}

// No list forbidden, a Claude model no list names is refused as unknown, as before; and while a
// list is pending, the passing refusal waits for it.
func TestDevyreClaudeModels_NoForbiddenListSendsNothingOnTrial(t *testing.T) {
	f := newFakeClaudeModels("claude-a.json")
	l := f.learner()
	l.trials = newDevyreClaudeTrials()
	l.served = func(string) bool { return false }
	l.Resolve(context.Background(), "claude-fable-6-0")
	if len(devyreOnTrial(l, "claude-a.json")) != 0 {
		t.Fatal("a model went on trial to an account whose list Anthropic shows")
	}
	pending := newFakeClaudeModels("claude-a.json", "claude-b.json")
	pending.credentials[1].Success = 1
	pending.fail["claude-b.json"] = fmt.Errorf("claude account models: %w", &executor.DevyreModelListRefused{What: "claude account models: the list", Status: 403})
	pending.fail["claude-a.json"] = errors.New("no network yet")
	lp := pending.learner()
	lp.trials = newDevyreClaudeTrials()
	lp.served = func(string) bool { return false }
	lp.Resolve(context.Background(), "claude-fable-6-0")
	if got := devyreOnTrial(lp, "claude-b.json"); len(got) != 0 {
		t.Fatalf("on trial while a list is pending: %v", got)
	}
}

// A model on trial is registered for its credential beside the catalog and the learned list.
func TestDevyreWithAccountClaudeModelsAddsTheModelsOnTrial(t *testing.T) {
	t.Cleanup(func() { devyreTrials.retain(map[string]struct{}{}) })
	devyreTrials.send("claude-fable-6-0", []*coreauth.Auth{{ID: "claude-trial.json"}}, time.Now())
	models := devyreWithAccountClaudeModels("claude-trial.json", []*ModelInfo{{ID: "claude-opus-5-5"}})
	if len(models) != 2 || models[1].ID != "claude-fable-6-0" || models[1].Type != "claude" {
		t.Fatalf("models %+v, want the catalog's and the one on trial", models)
	}
	if others := devyreWithAccountClaudeModels("claude-other.json", nil); len(others) != 0 {
		t.Fatalf("another credential's models %+v", others)
	}
}

// Round 5 of Anvil's convenience audit, nit: a lookup refused for good is warned of once a launch,
// then said at debug (one account's 403 warned about 380 times a day); a long-lived token's first
// lookup says its status once.
func TestDevyreClaudeModels_ARefusalForGoodIsWarnedOfOnce(t *testing.T) {
	saved := make(log.LevelHooks)
	for level, hooks := range log.StandardLogger().Hooks {
		saved[level] = append([]log.Hook(nil), hooks...)
	}
	hook := logtest.NewLocal(log.StandardLogger())
	level := log.GetLevel()
	log.SetLevel(log.InfoLevel)
	t.Cleanup(func() {
		log.SetLevel(level)
		log.StandardLogger().ReplaceHooks(saved)
	})
	f, l, _ := devyreForbiddenWorld(t)
	f.mu.Lock()
	f.credentials[1].Metadata = map[string]any{"setup_token": true}
	f.mu.Unlock()
	for range 3 {
		f.advance(devyreClaudeModelsTTL)
		l.Ensure(context.Background())
		idleClaude(t, l)
	}
	warned, first := 0, 0
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "claude account models") {
			warned++
		}
		if strings.Contains(entry.Message, "a long-lived token's first lookup here") {
			first++
			if entry.Data["status"] != 403 {
				t.Fatalf("first lookup's status %v, want 403", entry.Data["status"])
			}
		}
	}
	if warned != 1 || first != 1 {
		t.Fatalf("warned %d times and said the first lookup %d times, want once each", warned, first)
	}
}
