package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

// Whether a credential beside the refused one could take the request, as selection would find it.
func TestDevyreAnotherServes(t *testing.T) {
	const model = "devyre-another-serves"
	later := time.Now().Add(time.Hour)
	for _, tc := range []struct {
		name   string
		other  *Auth
		models []string
		want   bool
	}{
		{name: "nobody else", want: false},
		{name: "one that serves", other: &Auth{Status: StatusActive}, models: []string{model}, want: true},
		{name: "one without the model", other: &Auth{Status: StatusActive}, models: []string{"another-model"}, want: false},
		{name: "another provider's", other: &Auth{Provider: "claude", Status: StatusActive}, models: []string{model}, want: false},
		{name: "one turned off", other: &Auth{Status: StatusDisabled, Disabled: true}, models: []string{model}, want: false},
		{name: "one at its limit", other: &Auth{Status: StatusActive, Quota: QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: later}}, models: []string{model}, want: false},
		{name: "one signed out", other: &Auth{Status: StatusError, Unavailable: true, NextRetryAfter: later, LastError: &Error{Code: "unauthorized", Message: "unauthorized", HTTPStatus: http.StatusUnauthorized}}, models: []string{model}, want: false},
		{name: "one reconnecting", other: &Auth{Status: StatusActive, Metadata: map[string]any{"access_token": "made-up", "refresh_token": "made-up", "expired": time.Now().Add(-time.Minute).Format(time.RFC3339)}}, models: []string{model}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager := NewManager(nil, nil, nil)
			manager.RegisterExecutor(schedulerTestExecutor{provider: "codex"})
			manager.RegisterExecutor(schedulerTestExecutor{provider: "claude"})
			add := func(auth *Auth, id string, models []string) {
				auth.ID = id
				if auth.Provider == "" {
					auth.Provider = "codex"
				}
				if _, err := manager.Register(WithSkipPersist(context.Background()), auth); err != nil {
					t.Fatal(err)
				}
				infos := make([]*registry.ModelInfo, 0, len(models))
				for _, name := range models {
					infos = append(infos, &registry.ModelInfo{ID: name})
				}
				registry.GetGlobalRegistry().RegisterClient(id, auth.Provider, infos)
				t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
			}
			add(&Auth{Status: StatusActive}, "devyre-refused", []string{model})
			if tc.other != nil {
				add(tc.other, "devyre-other", tc.models)
			}
			if got := manager.DevyreAnotherServes(context.Background(), []string{"codex"}, model, "devyre-refused"); got != tc.want {
				t.Fatalf("DevyreAnotherServes = %t, want %t", got, tc.want)
			}
		})
	}
}
