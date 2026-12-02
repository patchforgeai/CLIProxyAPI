package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// devyre: the attack on long-lived tokens, its fourth round (its file probe): the refusal's start
// through a real token file and a real restart (a new manager loading the folder). One refusal
// writes nothing; a start the file keeps (from the second refusal on) is listed after a restart,
// and a request that works takes it out of the file.
func TestDevyreARefusalsStartThroughTheTokenFile(t *testing.T) {
	dir := t.TempDir()
	store := NewFileTokenStore()
	store.SetBaseDir(dir)
	ctx := context.Background()
	const name = "claude-long.json"
	refused := &cliproxyauth.Error{HTTPStatus: http.StatusUnauthorized, Message: `{"type":"error","error":{"type":"authentication_error","message":"OAuth access token is invalid."}}`}
	long := func(extra map[string]any) *cliproxyauth.Auth {
		metadata := map[string]any{"type": "claude", "email": "zeta@example.com", "access_token": "devyre-test-long-lived", "refresh_token": "",
			"scope": "user:inference", cliproxyauth.MetadataLongLived: true, "expired": time.Now().Add(300 * 24 * time.Hour).UTC().Format(time.RFC3339)}
		for key, value := range extra {
			metadata[key] = value
		}
		return &cliproxyauth.Auth{ID: name, FileName: name, Provider: "claude", Metadata: metadata}
	}
	fileKeeps := func() (string, bool) {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		var kept map[string]any
		if err := json.Unmarshal(raw, &kept); err != nil {
			t.Fatal(err)
		}
		since, ok := kept[cliproxyauth.MetadataAPIRefusedSince].(string)
		return since, ok
	}
	// One refusal: nothing written, nothing listed after a restart.
	m := cliproxyauth.NewManager(store, nil, nil)
	if _, err := m.Register(ctx, long(nil)); err != nil {
		t.Fatal(err)
	}
	m.MarkResult(ctx, cliproxyauth.Result{AuthID: name, Provider: "claude", Model: "model-a", Error: refused, SentWith: cliproxyauth.TokenDigest("devyre-test-long-lived")})
	if since, kept := fileKeeps(); kept {
		t.Fatalf("one refusal wrote %q to the file", since)
	}
	again := cliproxyauth.NewManager(store, nil, nil)
	if err := again.Load(ctx); err != nil {
		t.Fatal(err)
	}
	loaded, _ := again.GetByID(name)
	if listed := cliproxyauth.SignInListedStatusAcrossRestarts(loaded, time.Now()); listed.State != cliproxyauth.SignInFine {
		t.Fatalf("after one refusal and a restart: listed %q", listed.State)
	}
	// A start the file keeps (a token refusing): listed after a restart, gone with a request that works.
	start := time.Now().Add(-7 * time.Hour).UTC().Truncate(time.Second)
	if _, err := store.Save(ctx, long(map[string]any{cliproxyauth.MetadataAPIRefusedSince: start.Format(time.RFC3339)})); err != nil {
		t.Fatal(err)
	}
	restarted := cliproxyauth.NewManager(store, nil, nil)
	if err := restarted.Load(ctx); err != nil {
		t.Fatal(err)
	}
	refusing, _ := restarted.GetByID(name)
	if listed := cliproxyauth.SignInListedStatusAcrossRestarts(refusing, time.Now()); listed.State != cliproxyauth.SignInRefusing || !listed.Since.Equal(start) {
		t.Fatalf("after a restart: listed %+v, want refusing since %v", listed, start)
	}
	restarted.MarkResult(ctx, cliproxyauth.Result{AuthID: name, Provider: "claude", Model: "model-a", Success: true})
	if since, kept := fileKeeps(); kept {
		t.Fatalf("the file still keeps %q once a request worked", since)
	}
}
