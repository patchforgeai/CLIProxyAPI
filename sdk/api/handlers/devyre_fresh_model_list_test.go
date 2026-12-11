package handlers

import (
	"net/http"
	"testing"
)

func TestListAskedFresh(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header http.Header
		want   bool
	}{
		{"no header", http.Header{}, false},
		{"no-cache", http.Header{"Cache-Control": {"no-cache"}}, true},
		{"among other directives, any case", http.Header{"Cache-Control": {"max-stale=0, No-Cache"}}, true},
		{"no-cache naming fields", http.Header{"Cache-Control": {`no-cache="set-cookie"`}}, true},
		{"in a second header line", http.Header{"Cache-Control": {"max-age=60", "no-cache"}}, true},
		{"HTTP/1.0's pragma", http.Header{"Pragma": {"no-cache"}}, true},
		{"another directive only", http.Header{"Cache-Control": {"no-store, max-age=0"}}, false},
		{"a directive that only contains it", http.Header{"Cache-Control": {"x-no-cache-please"}}, false},
	} {
		r := &http.Request{Header: tc.header}
		if got := ListAskedFresh(r); got != tc.want {
			t.Errorf("%s: ListAskedFresh = %v, want %v", tc.name, got, tc.want)
		}
	}
	if ListAskedFresh(nil) {
		t.Error("no request asks nothing")
	}
}
