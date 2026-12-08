package cliproxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/codexaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// devyre: an account's model lookup the API refused renews its token once and looks again, and a
// last refusal holds the account's reads (devyre_lookup_refusal.go; round 9 of Anvil's convenience
// audit, X-A1: OpenAI refused a Mac's ChatGPT account's catalog 16 times in four hours while it was
// listed as fine; round 10, A/B's F3: reads only).

type lookupRenewer struct {
	mu       sync.Mutex
	renewals int
	// provider is the one it renews for ("codex" where empty).
	provider string
}

func (e *lookupRenewer) Identifier() string {
	if e.provider == "" {
		return "codex"
	}
	return e.provider
}

func (e *lookupRenewer) Execute(context.Context, *coreauth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}

func (e *lookupRenewer) ExecuteStream(context.Context, *coreauth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	return nil, nil
}

func (e *lookupRenewer) Refresh(_ context.Context, auth *coreauth.Auth) (*coreauth.Auth, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.renewals++
	auth.Metadata["access_token"] = "renewed-token"
	return auth, nil
}

func (e *lookupRenewer) CountTokens(context.Context, *coreauth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}

func (e *lookupRenewer) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, nil
}

func lookupFixture(t *testing.T) (*coreauth.Manager, *lookupRenewer, *coreauth.Auth) {
	t.Helper()
	return lookupFixtureOf(t, "codex")
}

// lookupFixtureOf is lookupFixture's credential of provider.
func lookupFixtureOf(t *testing.T, provider string) (*coreauth.Manager, *lookupRenewer, *coreauth.Auth) {
	t.Helper()
	renewer := &lookupRenewer{provider: provider}
	manager := coreauth.NewManager(nil, nil, nil)
	manager.RegisterExecutor(renewer)
	auth := &coreauth.Auth{ID: provider + "-lookup.json", Provider: provider, Metadata: map[string]any{
		"access_token":  "refused-token",
		"refresh_token": "refresh-token",
		"expired":       time.Now().Add(5 * 24 * time.Hour).UTC().Format(time.RFC3339),
	}}
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatalf("register: %v", err)
	}
	held, _ := manager.GetByID(auth.ID)
	return manager, renewer, held
}

// catalog stands in for OpenAI's catalog: it answers the tokens in accepted, and refuses the rest.
func catalog(asked *[]string, accepted ...string) func(*coreauth.Auth) ([]byte, error) {
	return func(auth *coreauth.Auth) ([]byte, error) {
		token, _ := auth.Metadata["access_token"].(string)
		*asked = append(*asked, token)
		for _, ok := range accepted {
			if token == ok {
				return []byte(`{"models":[]}`), nil
			}
		}
		return nil, &executor.DevyreModelListRefused{What: "codex account models: the catalog", Status: http.StatusUnauthorized}
	}
}

func TestDevyreALookupTheAPIRefusedRenewsTheTokenOnceAndLooksAgain(t *testing.T) {
	manager, renewer, auth := lookupFixture(t)
	var asked []string
	body, err := devyreLookUp(context.Background(), manager, auth, catalog(&asked, "renewed-token"))
	if err != nil || string(body) != `{"models":[]}` {
		t.Fatalf("looked up %q, %v: want the renewed token's answer", body, err)
	}
	if renewer.renewals != 1 || len(asked) != 2 || asked[1] != "renewed-token" {
		t.Fatalf("%d renewals, asked with %v", renewer.renewals, asked)
	}
	current, _ := manager.GetByID(auth.ID)
	if status := coreauth.SignInListedStatusOf(current, time.Now()); status.State != coreauth.SignInFine {
		t.Fatalf("listed %+v", status)
	}
}

// Refused again, the lookup holds the account's reads, never its requests (round 10 of Anvil's
// convenience audit, A/B's F3).
func TestDevyreALookupRefusedAgainHoldsTheAccountsReadsNotItsRequests(t *testing.T) {
	manager, renewer, auth := lookupFixture(t)
	var asked []string
	if _, err := devyreLookUp(context.Background(), manager, auth, catalog(&asked)); devyreListStatus(err) != http.StatusUnauthorized {
		t.Fatalf("looked up with %v, want the API's 401", err)
	}
	held, _ := manager.GetByID(auth.ID)
	if status := coreauth.SignInListedStatusOf(held, time.Now()); status.State != coreauth.SignInFine || held.Unavailable {
		t.Fatalf("listed %+v (unavailable %v), want fine", status, held.Unavailable)
	}
	if !coreauth.ReadsHeld(held, time.Now()) {
		t.Fatal("its reads are not held")
	}
	// Without a manager (a learner's tests), a lookup is made once as before.
	asked = nil
	if _, err := devyreLookUp(context.Background(), nil, auth, catalog(&asked)); err == nil || len(asked) != 1 || renewer.renewals != 1 {
		t.Fatalf("without a manager: %v, asked %v, %d renewals", err, asked, renewer.renewals)
	}
}

// A lookup made while the account's reads are held asks nothing: it waits with them (round 11 of
// Anvil's convenience audit, F9: a refused ChatGPT token's catalog was asked every 15 minutes
// through every hold).
func TestDevyreALookupWhileItsReadsAreHeldAsksNothing(t *testing.T) {
	manager, _, auth := lookupFixture(t)
	var asked []string
	if _, err := devyreLookUp(context.Background(), manager, auth, catalog(&asked)); devyreListStatus(err) != http.StatusUnauthorized {
		t.Fatalf("looked up with %v, want the API's 401", err)
	}
	refusedAsks := len(asked)
	held, _ := manager.GetByID(auth.ID)
	_, err := devyreLookUp(context.Background(), manager, held, catalog(&asked))
	var waits *devyreReadsHeld
	if !errors.As(err, &waits) || waits.Until.Before(time.Now()) {
		t.Fatalf("looked up with %v, want its reads' hold", err)
	}
	if len(asked) != refusedAsks {
		t.Fatalf("asked again while held: %v", asked)
	}
	if since, ok := coreauth.ReadsRefusedSince(held); !ok || since.After(time.Now()) {
		t.Fatalf("reads refused since %v (%v)", since, ok)
	}
}

// The Codex catalog's lookups of a refused token say so once a hold, and ask nothing until it ends.
func TestDevyreCodexModels_ARefusedTokensLookupsFollowItsReadHold(t *testing.T) {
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
	manager, _, auth := lookupFixture(t)
	learner := newDevyreCodexModelLearner(&Service{coreManager: manager})
	learner.store = codexaccountmodels.NewStore()
	learner.register = func(*coreauth.Auth) {}
	learner.credentials = func() []*coreauth.Auth {
		current, _ := manager.GetByID(auth.ID)
		return []*coreauth.Auth{current}
	}
	var asked []string
	refused := catalog(&asked)
	learner.fetch = func(_ context.Context, read *coreauth.Auth, _ string) ([]byte, error) {
		return refused(read)
	}
	for range 4 {
		learner.learn(learner.credentials()[0], codexaccountmodels.FloorClientVersion)
	}
	// The first lookup asks (and once more with the renewed token); the rest wait with its reads.
	if len(asked) != 2 {
		t.Fatalf("asked %v, want the first lookup's two asks alone", asked)
	}
	said, warned := 0, 0
	for _, entry := range hook.AllEntries() {
		if !strings.Contains(entry.Message, "codex account models") {
			continue
		}
		if strings.Contains(entry.Message, "catalog lookups wait") {
			said++
		}
		if entry.Level == log.WarnLevel {
			warned++
		}
	}
	if said != 1 || warned != 0 {
		t.Fatalf("said the hold %d times and warned %d times, want once and none", said, warned)
	}
	// Answered for the list (its catalog stands), so nothing waits on it.
	if _, ok := learner.store.Get(auth.ID); !ok {
		t.Fatal("a held credential left the list unanswered")
	}
}

// Claude's learner follows the same hold as Codex's (round 12 of Anvil's convenience audit, A/B's
// F2: it kept a credential whose reads were held pending, Claude's lists not known all launch):
// its lookups say the hold once and ask nothing until it ends, the credential counts as answered
// with no models of its own, and a Claude model no list names goes to it on trial.
func TestDevyreClaudeModels_ARefusedTokensLookupsFollowItsReadHold(t *testing.T) {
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
	manager, _, auth := lookupFixtureOf(t, "claude")
	learner := newDevyreClaudeModelLearner(&Service{coreManager: manager})
	learner.store = claudeaccountmodels.NewStore()
	learner.trials = newDevyreClaudeTrials()
	learner.register = func(*coreauth.Auth) {}
	learner.served = func(string) bool { return false }
	learner.credentials = func() []*coreauth.Auth {
		current, _ := manager.GetByID(auth.ID)
		return []*coreauth.Auth{current}
	}
	var asked []string
	refused := catalog(&asked)
	learner.fetch = func(_ context.Context, read *coreauth.Auth, _ string) ([]byte, error) {
		_, err := refused(read)
		return nil, err
	}
	for range 4 {
		learner.learn(learner.credentials()[0])
	}
	// The first lookup asks (and once more with the renewed token); the rest wait with its reads.
	if len(asked) != 2 {
		t.Fatalf("asked %v, want the first lookup's two asks alone", asked)
	}
	said, warned := 0, 0
	for _, entry := range hook.AllEntries() {
		if !strings.Contains(entry.Message, "claude account models") {
			continue
		}
		if strings.Contains(entry.Message, "lookups wait with them") {
			said++
		}
		if entry.Level == log.WarnLevel {
			warned++
		}
	}
	if said != 1 || warned != 0 {
		t.Fatalf("said the hold %d times and warned %d times, want once and none", said, warned)
	}
	if pending, _ := learner.Pending(); pending {
		t.Fatal("a held credential left Claude's lists not known")
	}
	if learned, ok := learner.store.Get(auth.ID); !ok || len(learned.Entries) != 0 {
		t.Fatalf("learned %+v (%v), want an answer with no models of its own", learned, ok)
	}
	if !learner.devyreTryUnlisted("claude-fable-6-0") {
		t.Fatal("a Claude model no list names is not sent on trial to the held credential")
	}
}

// An inference-only Claude token (a long-lived one's `user:inference`) may read no list of its
// account: Claude Code itself asks none with such a token, and its scope reaches none of the
// account's reads. Its lookup's 401 or 403 is its answer at the first lookup, its catalog standing
// and a model no list names sent to it on trial: no start waits out the backstop for it.
func TestDevyreClaudeModels_AnInferenceOnlyTokensRefusedListIsItsAnswerAtOnce(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		f := newFakeClaudeModels("claude-a.json")
		f.credentials[0].Metadata = map[string]any{"access_token": "devyre-test-long-lived", coreauth.MetadataLongLived: true}
		f.fail["claude-a.json"] = &executor.DevyreModelListRefused{What: "claude account models: the list", Status: status}
		l := f.learner()
		l.Ensure(context.Background())
		if pending, _ := l.Pending(); pending {
			t.Fatalf("%d: an inference-only token's refused list keeps Claude's lists pending", status)
		}
		if !l.listRefused("claude-a.json") {
			t.Fatalf("%d: its catalog does not stand alone", status)
		}
	}
}

// A catalog the API refuses with its words keeps them, never the rest of its body: the hold of the
// account's reads says them, and so does the line that says the hold began (round 16 of Anvil's
// convenience audit, A6, A9: ChatGPT's catalog kept the status alone, and the line said
// "unauthorized" of a token OpenAI said was revoked). Through the executor's own lookup, as the
// learner makes it.
func TestDevyreARefusedCatalogsHoldSaysTheAPIsWords(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":"token_revoked","message":"Your authentication token has been revoked.","type":"invalid_request_error"},"account_id":"acct_9f2c41d7e8"}`))
	}))
	t.Cleanup(server.Close)
	saved := make(log.LevelHooks)
	for level, hooks := range log.StandardLogger().Hooks {
		saved[level] = hooks
	}
	hook := logtest.NewGlobal()
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(saved) })

	manager, _, auth := lookupFixture(t)
	codex := executor.NewCodexExecutor(&config.Config{})
	_, err := devyreLookUp(context.Background(), manager, auth, func(read *coreauth.Auth) ([]byte, error) {
		asked := read.Clone()
		asked.Attributes = map[string]string{"base_url": server.URL}
		return codex.DevyreFetchAccountModels(context.Background(), asked, "0.163.0")
	})
	const words = "token_revoked: Your authentication token has been revoked."
	if devyreListStatus(err) != http.StatusUnauthorized || devyreListWords(err) != words {
		t.Fatalf("looked up with %v (words %q), want the API's 401 and its words", err, devyreListWords(err))
	}
	held, _ := manager.GetByID(auth.ID)
	until, answer, readsHeld := manager.ReadHold(auth.ID, held.Metadata["access_token"].(string))
	if !readsHeld || until.Before(time.Now()) || answer != words {
		t.Fatalf("its reads' hold: %t until %s, answer %q, want held with the API's words", readsHeld, until, answer)
	}
	said := false
	for _, entry := range hook.AllEntries() {
		line, _ := entry.String()
		if strings.Contains(line, "acct_9f2c41d7e8") {
			t.Fatalf("a line holds the body's account id: %s", line)
		}
		if entry.Level == log.InfoLevel && strings.Contains(entry.Message, "refused its token on a read") && strings.Contains(entry.Message, words) {
			said = true
		}
	}
	if !said {
		t.Fatal("no line says the hold began in the API's words")
	}
}
