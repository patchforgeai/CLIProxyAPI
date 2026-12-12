package models

import "github.com/router-for-me/CLIProxyAPI/v8/internal/codexaccountmodels"

// devyreWithAccountTemplates adds, for each model OpenAI lists for a Codex
// account (internal/codexaccountmodels) that the client catalog has no template
// for, OpenAI's own entry as its template: Codex then gets the metadata OpenAI
// gives it for the model instead of a generic stand-in. The catalog's templates
// win; the cached map is never written, a copy is returned when one is added.
func devyreWithAccountTemplates(learned map[string]codexaccountmodels.Template, templates map[string]map[string]any) map[string]map[string]any {
	if len(learned) == 0 || templates == nil {
		return templates
	}
	var out map[string]map[string]any
	for slug, account := range learned {
		if _, ok := templates[slug]; ok {
			continue
		}
		if out == nil {
			out = make(map[string]map[string]any, len(templates)+len(learned))
			for key, value := range templates {
				out[key] = value
			}
		}
		out[slug] = cloneCodexClientModelMap(account.Entry)
	}
	if out == nil {
		return templates
	}
	return out
}

// OpenAI tailors its list to the requesting Codex version. For that client,
// use the validated account levels even when the static template knows the
// model already. The generic allowlist loses new modes such as Persistent.
// Apply explicit model constraints afterwards, as for a static template.
func devyreAccountEfforts(entry map[string]any, account codexaccountmodels.Template, id, version string, providers ProvidersForModelFunc) bool {
	if account.Entry == nil || !codexaccountmodels.ValidVersion(version) ||
		codexaccountmodels.CompareVersions(version, account.ClientVersion) != 0 ||
		!supportsExtendedReasoningLevels(version) || !isPureCodexProvider(id, providers) {
		return false
	}
	entry["supported_reasoning_levels"] = cloneCodexClientModelValue(account.Entry["supported_reasoning_levels"])
	entry["default_reasoning_level"] = account.Entry["default_reasoning_level"]
	return true
}
