package handlers

import (
	"net/http"
	"strings"
)

// ListAskedFresh reports whether a model list request asks for the accounts'
// models as their providers list them now (devyre): Cache-Control: no-cache,
// which asks a cache to check with the origin before it answers (RFC 9111,
// 5.2.1.4), or HTTP/1.0's Pragma: no-cache. Anvil asks so as its model menu
// opens and when the person checks again, so a model a provider made available
// since the accounts' last answers is listed then, not once those answers are 15
// minutes old and a later list has refreshed them behind it. The learners ask
// the providers for it at most once a minute (codexaccountmodels.Refresh,
// claudeaccountmodels.Refresh).
func ListAskedFresh(r *http.Request) bool {
	if r == nil {
		return false
	}
	for _, header := range []string{"Cache-Control", "Pragma"} {
		for _, value := range r.Header.Values(header) {
			for _, directive := range strings.Split(value, ",") {
				name, _, _ := strings.Cut(strings.TrimSpace(directive), "=")
				if strings.EqualFold(strings.TrimSpace(name), "no-cache") {
					return true
				}
			}
		}
	}
	return false
}
