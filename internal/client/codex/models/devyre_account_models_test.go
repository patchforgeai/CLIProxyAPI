package models

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/codexaccountmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

// openAIEntry is a complete Codex client entry as OpenAI lists one: the
// embedded catalog's first entry under another slug and name.
func openAIEntry(t *testing.T, slug, displayName string) map[string]any {
	t.Helper()
	var payload codexClientModelsPayload
	if err := json.Unmarshal(registry.GetCodexClientModelsJSON(), &payload); err != nil || len(payload.Models) == 0 {
		t.Fatalf("embedded codex client catalog: %v", err)
	}
	entry := cloneCodexClientModelMap(payload.Models[0])
	entry["slug"] = slug
	entry["display_name"] = displayName
	entry["description"] = "OpenAI's own description of " + slug + "."
	return entry
}

func TestCodexClientModels_AccountModelsUseOpenAIsEntry(t *testing.T) {
	const slug = "gpt-devyre-openai-only"
	store := codexaccountmodels.Default()
	t.Cleanup(func() { store.Retain(nil) })

	before := BuildResponseForClient([]map[string]any{{"id": slug}}, nil, false, "0.163.0")
	beforeModels := before["models"].([]map[string]any)
	if len(beforeModels) != 1 || beforeModels[0]["description"] == "OpenAI's own description of "+slug+"." {
		t.Fatalf("before OpenAI was asked, the generic stand-in describes it: %+v", beforeModels)
	}

	store.Set("codex-a.json", codexaccountmodels.Learned{
		ClientVersion: "0.163.0",
		At:            time.Unix(1, 0),
		Entries: []map[string]any{
			openAIEntry(t, slug, "GPT Devyre OpenAI Only"),
			// The catalog's own template wins over the account's entry.
			openAIEntry(t, "gpt-5.5", "Not the catalog's"),
		},
	})
	resp := BuildResponseForClient([]map[string]any{{"id": slug}, {"id": "gpt-5.5"}}, nil, false, "0.163.0")
	models := resp["models"].([]map[string]any)
	bySlug := map[string]map[string]any{}
	for _, model := range models {
		bySlug[stringModelValue(model, "slug")] = model
	}
	if got := bySlug[slug]["description"]; got != "OpenAI's own description of "+slug+"." {
		t.Fatalf("description = %v, want OpenAI's entry as the template", got)
	}
	if got := bySlug["gpt-5.5"]["display_name"]; got == "Not the catalog's" {
		t.Fatal("the catalog's template must win")
	}

	// The cached templates were never written.
	templates, _, err := loadCodexClientModelTemplatesSnapshot(registry.GetCodexClientModelsSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := templates[slug]; ok {
		t.Fatal("the account's entry leaked into the cached catalog")
	}
}

func TestAccountEffortsReachCodexPicker(t *testing.T) {
	store := codexaccountmodels.Default()
	t.Cleanup(func() { store.Retain(nil) })
	const version = "0.177.3"
	const fresh = "gpt-new-model"
	levels := []any{
		map[string]any{"effort": "medium", "description": "Usual"},
		map[string]any{"effort": "ultra", "description": "Delegate"},
		map[string]any{"effort": "persistent", "description": "Long tasks"},
		map[string]any{"effort": "future", "description": "New level"},
	}
	for _, slug := range []string{fresh, "gpt-5.5"} {
		entry := openAIEntry(t, slug, "From account")
		entry["supported_reasoning_levels"] = levels
		entry["default_reasoning_level"] = "future"
		store.Set("account", codexaccountmodels.Learned{ClientVersion: version, Entries: []map[string]any{entry}})
		list := func(client string, providers []string, override bool) map[string]any {
			model := map[string]any{"id": slug}
			if override {
				model["thinking"] = &registry.ThinkingSupport{Levels: []string{"low"}}
			}
			resp := BuildResponseForClient([]map[string]any{model}, func(string) []string { return providers }, false, client)
			return resp["models"].([]map[string]any)[0]
		}
		native := []string{"codex"}
		got := list(version, native, false)
		if !reflect.DeepEqual(got["supported_reasoning_levels"], levels) || got["default_reasoning_level"] != "future" {
			t.Errorf("%s: got %v, default %v", slug, got["supported_reasoning_levels"], got["default_reasoning_level"])
		}
		for name, other := range map[string]map[string]any{
			"older":    list("0.176.0", native, false),
			"unknown":  list("", native, false),
			"mixed":    list(version, []string{"codex", "other"}, false),
			"explicit": list(version, native, true),
		} {
			for _, raw := range other["supported_reasoning_levels"].([]any) {
				level := raw.(map[string]any)["effort"]
				if level == "persistent" || level == "future" || (name == "explicit" && level != "low") {
					t.Errorf("%s %s leaked %v", slug, name, level)
				}
			}
		}
		got["supported_reasoning_levels"].([]any)[0].(map[string]any)["description"] = "changed"
		if levels[0].(map[string]any)["description"] != "Usual" {
			t.Fatal("the response shares the account's entry")
		}
	}
}
