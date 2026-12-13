package depsdev

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

func TestLookup(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		switch r.URL.EscapedPath() {
		case "/v3/systems/npm/packages/@babel%2Fcore/versions/7.0.0":
			_, _ = w.Write([]byte(`{"publishedAt":"2018-08-27T14:00:00Z","licenses":["MIT"],"isDeprecated":true}`))
		case "/v3/systems/go/packages/golang.org%2Fx%2Fnet/versions/v0.17.0":
			_, _ = w.Write([]byte(`{"publishedAt":"2023-10-10T15:45:19Z","licenses":["BSD-3-Clause","non-standard"]}`))
		case "/v3/systems/cargo/packages/broken/versions/1.0.0":
			http.Error(w, "nope", http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := NewClient(srv.URL)
	c.Concurrency = 1
	babel := lockfile.Package{Name: "@babel/core", Version: "7.0.0", Ecosystem: lockfile.Npm}
	net := lockfile.Package{Name: "golang.org/x/net", Version: "v0.17.0", Ecosystem: lockfile.Go}
	unknown := lockfile.Package{Name: "nothing", Version: "1.0", Ecosystem: lockfile.PyPI}
	broken := lockfile.Package{Name: "broken", Version: "1.0.0", Ecosystem: lockfile.CratesIO}
	got, failed := c.Lookup(context.Background(), []lockfile.Package{babel, net, unknown, broken})
	if failed != 1 {
		t.Errorf("failed = %d, want 1 (paths: %v)", failed, paths)
	}
	b := got[Key(babel)]
	if !b.Deprecated || strings.Join(b.Licenses, ",") != "MIT" || !b.PublishedAt.Equal(time.Date(2018, 8, 27, 14, 0, 0, 0, time.UTC)) {
		t.Errorf("babel = %+v", b)
	}
	if n := got[Key(net)]; strings.Join(n.Licenses, ",") != "BSD-3-Clause" {
		t.Errorf("net = %+v", n)
	}
	if _, ok := got[Key(unknown)]; ok {
		t.Error("unknown package should be absent")
	}
}
