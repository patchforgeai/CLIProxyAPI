package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	log "github.com/sirupsen/logrus"
)

// The router's log names no address (devyre_log_names.go, internal/logging/devyre_redact.go):
// every shape of line the attack on round 5 of Anvil's convenience audit found naming a token
// file, at its level, written as the router writes it, and none names an address.

// addressedFiles are token files as the providers name them: claude-<address>.json,
// claude-<8 hex>-<address>.json, codex-<hash>-<address>-<plan>.json.
var addressedFiles = []struct{ provider, file, address string }{
	{"claude", "claude-ada.lovelace@example.com.json", "ada.lovelace@example.com"},
	{"claude", "claude-1a2b3c4d-kai.zeta@example.org.json", "kai.zeta@example.org"},
	{"codex", "codex-9f8e7d6c-Sam.Rivera@example.net-plus.json", "Sam.Rivera@example.net"},
}

// failingSaveStore refuses every save with the error a file store gives: the file's full path.
type failingSaveStore struct{}

func (failingSaveStore) List(context.Context) ([]*Auth, error) { return nil, nil }

func (failingSaveStore) Save(_ context.Context, auth *Auth) (string, error) {
	return "", fmt.Errorf("save auth file: %w", &fs.PathError{Op: "open", Path: auth.Attributes[AttributePath], Err: fs.ErrPermission})
}

func (failingSaveStore) Delete(context.Context, string) error { return nil }

// routerLog writes the standard logger's lines as the router does (LogFormatter, the caller
// reported), at debug, into the returned buffer until the test ends.
func routerLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	logger := log.StandardLogger()
	out, formatter, level, caller := logger.Out, logger.Formatter, logger.GetLevel(), logger.ReportCaller
	var buffer bytes.Buffer
	logger.SetOutput(&buffer)
	logger.SetFormatter(&logging.LogFormatter{})
	logger.SetLevel(log.DebugLevel)
	logger.SetReportCaller(true)
	t.Cleanup(func() {
		logger.SetOutput(out)
		logger.SetFormatter(formatter)
		logger.SetLevel(level)
		logger.SetReportCaller(caller)
	})
	return &buffer
}

// addressedAuth is a credential as the watcher's synthesizer makes it of a token file in dir.
func addressedAuth(dir, provider, file, address string) *Auth {
	path := filepath.Join(dir, file)
	return &Auth{
		ID:       file,
		FileName: file,
		Provider: provider,
		Label:    address,
		Attributes: map[string]string{
			AttributeSource:        path,
			AttributePath:          path,
			AttributeSourceBackend: AuthSourceFile,
		},
		Metadata: map[string]any{"type": provider, "email": address, "access_token": "at", "refresh_token": "rt"},
	}
}

// assertNoAddress fails on a line of `written` that names one of the addresses, or any address.
func assertNoAddress(t *testing.T, written string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(written), "\n") {
		lower := strings.ToLower(line)
		for _, each := range addressedFiles {
			local, domain, _ := strings.Cut(strings.ToLower(each.address), "@")
			if strings.Contains(lower, local) || strings.Contains(lower, domain) {
				t.Errorf("a line names %s: %s", each.address, line)
			}
		}
		if found := logging.AddressesIn(line); len(found) > 0 {
			t.Errorf("a line names an address: %s", line)
		}
	}
}

func TestEveryLineOfACredentialNamesItByItsLabel(t *testing.T) {
	written := routerLog(t)
	dir := filepath.Join(t.TempDir(), "Anvil", "router", "auths")
	ctx := context.Background()
	m := NewManager(failingSaveStore{}, nil, nil)
	var auths []*Auth
	for _, each := range addressedFiles {
		// Register's save fails with the file's path: "failed to persist registered auth".
		registered, err := m.Register(ctx, addressedAuth(dir, each.provider, each.file, each.address))
		if err != nil {
			t.Fatalf("Register: %v", err)
		}
		// Update's save fails too: "failed to persist updated auth" (conductor_lifecycle.go).
		if _, err := m.Update(ctx, registered); err != nil {
			t.Fatalf("Update: %v", err)
		}
		auths = append(auths, registered)
	}

	for _, auth := range auths {
		path := auth.Attributes[AttributePath]
		base := filepath.Base(path)
		pathError := &fs.PathError{Op: "open", Path: path, Err: fs.ErrPermission}
		session := "2b7d0c4e-0000-4000-8000-000000000001"
		entry := logEntryWithRequestID(ctx)

		// The watcher (internal/watcher/events.go, clients.go, synthesizer/file.go).
		log.Debugf("auth file unchanged (hash match), skipping reload: %s", base)
		log.Infof("auth file changed (%s): %s, processing incrementally", "WRITE", base)
		log.WithError(pathError).Warnf("skipping auth file %s", base)
		log.Errorf("failed to read auth file %s: %v", base, pathError)
		log.Errorf("failed to parse auth file %s: %v", base, errors.New("unexpected end of JSON input"))

		// Persist failures (conductor_refresh.go, conductor_selection.go), the wrapped error
		// holding the file's path.
		saveError := fmt.Errorf("save auth file: %w", pathError)
		log.WithFields(log.Fields{"auth_id": auth.ID, "credential": auth.ID, "provider": auth.Provider}).Warnf("persist refreshed auth %s (%s) failed: %v", auth.Provider, auth.ID, saveError)
		entry.WithField("auth_id", auth.ID).Warnf("failed to persist auth changes during model state reconciliation: %v", saveError)

		// Session affinity (selector.go, devyre_placement.go, devyre_focus.go,
		// devyre_transient.go, devyre_transient_soft.go), debug lines included.
		entry.Debugf("session-affinity: cache hit | session=%s auth=%s provider=%s model=%s", truncateSessionID(session), auth.ID, auth.Provider, "m")
		entry.Infof("session-affinity: cache hit but auth unavailable, reselected | session=%s from=%s auth=%s provider=%s model=%s%s", truncateSessionID(session), auths[0].ID, auth.ID, auth.Provider, "m", "")
		entry.Infof("session-affinity: fork cache hit | session=%s parent=%s auth=%s provider=%s model=%s", truncateSessionID(session), truncateSessionID(session), auth.ID, auth.Provider, "m")
		entry.Debugf("session-affinity: fallback cache hit | session=%s fallback=%s auth=%s provider=%s model=%s", truncateSessionID(session), truncateSessionID(session), auth.ID, auth.Provider, "m")
		entry.Infof("session-affinity: bound auth failed, reselected | session=%s from=%s auth=%s provider=%s model=%s%s", truncateSessionID(session), auths[1].ID, auth.ID, auth.Provider, "m", "")
		entry.Infof("session-affinity: fork bound to new auth | session=%s parent=%s auth=%s provider=%s model=%s", truncateSessionID(session), truncateSessionID(session), auth.ID, auth.Provider, "m")
		entry.Infof("session-affinity: cache miss, new binding | session=%s auth=%s provider=%s model=%s", truncateSessionID(session), auth.ID, auth.Provider, "m")
		entry.Infof("session-affinity: LCP fork hit | session=%s parent=%s prefix=%d auth=%s provider=%s model=%s", truncateSessionID(session), truncateSessionID(session), 12, auth.ID, auth.Provider, "m")
		entry.Infof("session-affinity: LCP cache miss, new binding | session=%s auth=%s provider=%s model=%s", truncateSessionID(session), auth.ID, auth.Provider, "m")
		entry.Infof("session-affinity: subagent left its parent's auth without headroom | session=%s parent=%s agent=%s auth=%s provider=%s model=%s headroom=%q", truncateSessionID(session), truncateSessionID(session), "Explore", auth.ID, auth.Provider, "m", "5h at 97%")
		selectorLogEntry(ctx).Infof("session-affinity: focus takes over the binding | session=%s from=%s focus=%s provider=%s model=%s", truncateSessionID(session), auths[2].ID, auth.ID+","+auths[0].ID, auth.Provider, "m")
		entry.Infof("session-affinity: transient failure on the bound auth, retrying it | session=%s auth=%s provider=%s model=%s retry=%d/%d wait=%s", truncateSessionID(session), auth.ID, auth.Provider, "m", 1, 3, time.Second)
		entry.Infof("session-affinity: transient failure kept the auth and its sessions | session=%s auth=%s provider=%s model=%s status=%d", truncateSessionID(session), auth.ID, auth.Provider, "m", 529)

		// The conductor and quota, through formatAuthIdentity (auth_file=<file>), run as written.
		warnLogUpstreamFailure(ctx, nil, auth.Provider, "m", auth, time.Second, &Error{HTTPStatus: 529, Message: "overloaded: " + path})
		cooling := auth.Clone()
		cooling.Quota = QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: time.Now().Add(time.Hour)}
		entry.Warnf("auth unavailable: %d of %d candidate(s) for model %q (provider=%s) are in cooldown: %s", 1, 3, "m", auth.Provider, authCoolingSummary(cooling, "m", cooling.Quota.NextRecoverAt, time.Now()))
		entry.Infof("quota: held | provider=%s auth=%s model=%s scope=%s rejected=%s%s until=%s in=%s", auth.Provider, formatAuthIdentity(auth, auth.Provider), "m", "credential", "5h", "", "later", "1h")
		DevyreLogQuotaLifted(auth, "usage")
		devyreLogModelsLifted(auth, []string{"m"}, "usage")
		devyreLogQuotaKept(cooling, "usage still at 100%", time.Now())

		// Account models (sdk/cliproxy/devyre_*_account_models.go).
		log.WithError(fmt.Errorf("refresh of %s: unauthorized", auth.ID)).Warnf("claude account models: could not ask Anthropic for auth=%s; keeping what it had", auth.ID)
		log.Infof("claude account models: auth=%s models=%s", auth.ID, "m")
		log.Infof("codex account models: auth=%s client_version=%s models=%s", auth.ID, "0.1", "m")

		// Routing focus (internal/api/handlers/management/devyre_routing_focus.go,
		// internal/api/devyre_routing_focus.go).
		log.WithFields(log.Fields{"auth": auth.ID, "provider": auth.Provider, "until": "-"}).Infof("routing focus: set | auth=%s provider=%s until=%s", auth.ID, auth.Provider, "-")
		log.WithField("auth", auth.ID).Infof("routing focus: cleared | auth=%s", auth.ID)
		log.Infof("routing focus: loaded | auth=%s provider=%s until=%s", auth.ID, auth.Provider, "-")

		// The rest: service_auth.go, the management auth files, the sealing of auth files.
		log.Errorf("failed to %s auth %s: %v", "update", auth.ID, saveError)
		log.WithError(pathError).Warnf("failed to stat auth file %s", path)
		log.Warnf("auth files: cannot read %s: %v", path, pathError)
		log.Warnf("auth files: %s is not a regular file; left as it is", base)
		log.Warnf("auth files: could not seal %s: %v", base, pathError)

		// A path written with forward slashes, quoted, or escaped in a URL.
		log.WithField("credential", path).Infof("request for %s", "/v0/management/auth-files?name="+strings.ReplaceAll(base, "@", "%40"))
	}

	// A credential that unloaded keeps its label for the lines about it that follow.
	m.Remove(ctx, auths[0].ID)
	log.Infof("auth file changed (%s): %s, processing incrementally", "REMOVE", auths[0].ID)

	got := written.String()
	assertNoAddress(t, got)
	for _, auth := range auths {
		label := signInName(auth)
		if count := strings.Count(got, label); count < 30 {
			t.Errorf("the log names %s %d times, want every line about it: %s", label, count, got)
		}
	}
	if !strings.Contains(got, "persist registered auth") || !strings.Contains(got, "failed to persist updated auth") {
		t.Fatalf("the conductor's own persist lines were not written: %s", got)
	}
	if !strings.Contains(got, "auth file changed (REMOVE): "+signInName(auths[0])) {
		t.Errorf("a removed credential's line lost its label: %s", got)
	}
}

func TestAnAddressNoCredentialNamesIsMarked(t *testing.T) {
	written := routerLog(t)
	// A credential deleted before this run (a wrapped error of its file), or not loaded yet (the
	// watcher's first line of a new sign-in), an address in a URL, and a module's version.
	log.WithError(&fs.PathError{Op: "remove", Path: "/auths/claude-ola.nobody@example.dev.json", Err: fs.ErrNotExist}).Warnf("failed to delete auth file")
	log.Infof("auth file changed (%s): %s, processing incrementally", "CREATE", "codex-0a0b0c0d-Ola.Nobody@Example.dev-team.json")
	log.Debugf("GET /v0/management/oauth-callback?login_hint=ola.nobody%%40example.dev")
	log.Infof("built with github.com/sirupsen/logrus@v1.9.3")
	got := written.String()
	for _, part := range []string{"ola.nobody", "example.dev"} {
		if strings.Contains(strings.ToLower(got), part) {
			t.Errorf("the log names %q: %s", part, got)
		}
	}
	if strings.Count(got, logging.AddressMark) != 3 {
		t.Errorf("want three addresses marked: %s", got)
	}
	if !strings.Contains(got, "logrus@v1.9.3") {
		t.Errorf("a module's version is no address: %s", got)
	}
}
