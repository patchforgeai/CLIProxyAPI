package auth

import (
	"path/filepath"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
)

// devyre: the router's log names a credential by its provider and index alone, never by an
// address (devyre/README.md, "The log names no address"). A token file is named for its
// account's address and its name is the credential's ID, so the conductor hands the log each name
// of every credential it holds as it loads them (Register, Update, Load) and says when one
// unloads (Remove, a Load without it): the log writes each line with those names replaced by the
// credential's label (internal/logging/devyre_redact.go), whichever line names it.

// nameInLog has every log line name `auth` by its label, signInName's: wherever a line would name
// its ID, its file's name or path, or an address it holds.
func nameInLog(auth *Auth) {
	if auth == nil || strings.TrimSpace(auth.ID) == "" {
		return
	}
	logging.NameCredential(auth.ID, signInName(auth), logNamesOf(auth)...)
}

// unnameInLog: the credential `id` unloaded; its names stay replaced for the lines about it that
// follow.
func unnameInLog(id string) {
	logging.CredentialGone(id)
}

// logNamesOf lists the names a line could give `auth`: for one backed by a file its ID, the
// file's name and path, and every address in them, its label, its attributes and its file's
// fields (the token file's "email"). A credential of the config (an API key) has no file, and an
// ID that names nothing of the person.
func logNamesOf(auth *Auth) []string {
	var names []string
	add := func(text string) {
		names = append(names, logging.AddressesIn(text)...)
	}
	paths := []string{auth.FileName}
	if auth.Attributes != nil {
		paths = append(paths, auth.Attributes[AttributePath], auth.Attributes[AttributeSource])
	}
	fileBacked := false
	for _, path := range paths {
		if path = strings.TrimSpace(path); path != "" {
			fileBacked = true
			names = append(names, path, filepath.Base(path))
		}
	}
	if fileBacked || (auth.Attributes != nil && auth.Attributes[AttributeSourceBackend] == AuthSourceFile) {
		names = append(names, auth.ID, filepath.Base(auth.ID))
	}
	add(auth.ID)
	add(auth.Label)
	for _, path := range paths {
		add(path)
	}
	for _, value := range auth.Attributes {
		add(value)
	}
	for _, value := range auth.Metadata {
		if text, ok := value.(string); ok {
			add(text)
		}
	}
	return names
}
