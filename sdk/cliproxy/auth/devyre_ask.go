package auth

// devyre: the one request the router sends of its own with a Claude sign-in, for an inference-only
// token above all (devyre_long_lived.go). Such a token reads no account settings and no usage page, so a request is
// the only question it can put to Anthropic: whether its account is refused still
// (devyre_account_hold_try.go), and what is left of its limits before anyone used it
// (devyre_first_reading.go). It is the smallest there is, one token of one model, sent through the
// credential's executor as every request of a session is, and its answer is marked as any
// request's: its rate-limit headers are the account's reading, its refusal holds what a refusal
// holds.

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeaccountmodels"
	internallogging "github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

const (
	// devyreAskTimeout bounds one request of the router's own.
	devyreAskTimeout = 30 * time.Second
	// devyreAskModel is the model asked on where nothing names another: one every plan served when
	// it was chosen.
	devyreAskModel = "claude-haiku-4-5"
	// devyreAskModelsMax bounds the models one question is asked on.
	devyreAskModelsMax = 4
)

// devyreAsk sends one request of the router's own on model with the credential's token and marks its
// answer as any request's (MarkResult), the response's headers with it: a reply is the account's
// reading as a session's is. The caller holds the credential in m.devyre.asking, and not m.mu.
func (m *Manager) devyreAsk(snapshot *Auth, model string) Result {
	m.mu.RLock()
	ask := m.devyre.ask
	m.mu.RUnlock()
	if ask == nil {
		ask = m.devyreSendAsk
	}
	ctx, cancel := context.WithTimeout(internallogging.WithFreshResponseHeadersHolder(context.Background()), devyreAskTimeout)
	defer cancel()
	err := ask(ctx, snapshot, model)
	result := Result{
		AuthID:   snapshot.ID,
		Provider: snapshot.Provider,
		Model:    model,
		Success:  err == nil,
		SentWith: TokenDigest(authAccessToken(snapshot)),
	}
	if err != nil {
		result.Error = resultErrorFromError(err)
	}
	m.MarkResult(ctx, result)
	return result
}

// devyreSendAsk sends the request through the credential's executor, as Claude Code would send it:
// one token of model, in Claude's own format.
func (m *Manager) devyreSendAsk(ctx context.Context, auth *Auth, model string) error {
	executor := m.executorFor(strings.ToLower(strings.TrimSpace(auth.Provider)))
	if executor == nil {
		return &Error{Code: "executor_not_found", Message: "no executor for the credential's provider"}
	}
	payload, errPayload := json.Marshal(map[string]any{
		"model":      model,
		"max_tokens": 1,
		"messages":   []map[string]any{{"role": "user", "content": "Hi"}},
	})
	if errPayload != nil {
		return errPayload
	}
	_, err := executor.Execute(ctx, auth, cliproxyexecutor.Request{Model: model, Payload: payload}, cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FormatClaude,
		Metadata:     map[string]any{},
	})
	return err
}

// devyreAskModels are the models to ask the credential on, the cheapest it serves first
// (claudeaccountmodels.CheapestFirst: Haiku's newest before anything dearer), devyreAskModel after
// them where it lists others; never empty.
func devyreAskModels(authID string) []string {
	served := registry.GetGlobalRegistry().GetModelsForClient(authID)
	entries := make([]claudeaccountmodels.Entry, 0, len(served))
	for _, model := range served {
		if model == nil {
			continue
		}
		entry := claudeaccountmodels.Entry{ID: model.ID}
		if model.Created > 0 {
			entry.CreatedAt = time.Unix(model.Created, 0).UTC().Format(time.RFC3339)
		}
		entries = append(entries, entry)
	}
	models := claudeaccountmodels.CheapestFirst(entries)
	if len(models) >= devyreAskModelsMax {
		models = models[:devyreAskModelsMax-1]
	}
	for _, model := range models {
		if strings.EqualFold(model, devyreAskModel) {
			return models
		}
	}
	return append(models, devyreAskModel)
}
