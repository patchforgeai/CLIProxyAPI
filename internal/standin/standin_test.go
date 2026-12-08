package standin

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A build that uses no stand-in hands back the transport it is given, unchanged.
func TestWithoutAStandInTheTransportIsUnchanged(t *testing.T) {
	wrap = nil
	given := &http.Transport{}
	if got := Transport(given); got != given {
		t.Fatalf("Transport = %v, want the transport given", got)
	}
	if got := Transport(nil); got != nil {
		t.Fatalf("Transport(nil) = %v, want nil", got)
	}
}

// With one, a request to a provider's host reaches the stand-in plainly, its path, query, body and
// headers kept and the host it was meant for named; one to this computer goes as it was.
func TestAStandInTakesEveryRequestForAnotherHost(t *testing.T) {
	t.Cleanup(func() { wrap = nil })
	var seen []string
	stand := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Header.Get(Header)+" "+r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization")+" "+string(body))
		_, _ = w.Write([]byte("stand-in"))
	}))
	t.Cleanup(stand.Close)
	dir := t.TempDir()
	if errWrite := os.WriteFile(filepath.Join(dir, OriginFile), []byte(stand.URL+"\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	Use(func() (*url.URL, error) { return ReadOrigin(dir) })
	client := &http.Client{Transport: Transport(http.DefaultTransport)}

	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages?beta=true", strings.NewReader(`{"a":1}`))
	req.Header.Set("Authorization", "Bearer made-up")
	resp, errDo := client.Do(req)
	if errDo != nil {
		t.Fatal(errDo)
	}
	_ = resp.Body.Close()
	resp, errDo = client.Get(stand.URL + "/here")
	if errDo != nil {
		t.Fatal(errDo)
	}
	_ = resp.Body.Close()
	want := []string{
		"api.anthropic.com POST /v1/messages?beta=true Bearer made-up {\"a\":1}",
		" GET /here  ",
	}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Fatalf("the stand-in saw\n%s\nwant\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}
}

// An origin that is not on this computer, or none, sends nothing anywhere.
func TestAStandInIsOnThisComputerOrNothingIsSent(t *testing.T) {
	dir := t.TempDir()
	if _, errRead := ReadOrigin(dir); errRead == nil {
		t.Fatal("read an origin from no file")
	}
	for _, origin := range []string{"http://203.0.113.7:8080", "https://127.0.0.1:1", "http://example.com:80", "not a url"} {
		if errWrite := os.WriteFile(filepath.Join(dir, OriginFile), []byte(origin), 0o600); errWrite != nil {
			t.Fatal(errWrite)
		}
		if _, errRead := ReadOrigin(dir); errRead == nil {
			t.Fatalf("took %q as the stand-in's origin", origin)
		}
	}
	t.Cleanup(func() { wrap = nil })
	Use(func() (*url.URL, error) { return ReadOrigin(dir) })
	req, _ := http.NewRequest(http.MethodGet, "https://platform.claude.com/v1/oauth/token", nil)
	if _, errDo := Transport(http.DefaultTransport).RoundTrip(req); errDo == nil {
		t.Fatal("a request went with no stand-in on this computer")
	}
}
