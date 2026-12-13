package depsdev

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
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

func TestLookupSystems(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.EscapedPath()] = true
		mu.Unlock()
		_, _ = w.Write([]byte(`{"licenses":["MIT"]}`))
	}))
	defer srv.Close()
	pkgs := []lockfile.Package{
		{Name: "rack", Version: "3.0.9", Ecosystem: lockfile.RubyGems},
		{Name: "Newtonsoft.Json", Version: "13.0.3", Ecosystem: lockfile.NuGet},
		{Name: "org.slf4j:slf4j-api", Version: "2.0.9", Ecosystem: lockfile.Maven},
		// deps.dev has no Packagist data, so nothing is asked.
		{Name: "guzzlehttp/guzzle", Version: "7.8.1", Ecosystem: lockfile.Packagist},
	}
	got, failed := NewClient(srv.URL).Lookup(context.Background(), pkgs)
	if failed != 0 {
		t.Errorf("failed = %d", failed)
	}
	want := map[string]bool{
		"/v3/systems/rubygems/packages/rack/versions/3.0.9":               true,
		"/v3/systems/nuget/packages/newtonsoft.json/versions/13.0.3":      true,
		"/v3/systems/maven/packages/org.slf4j%3Aslf4j-api/versions/2.0.9": true,
	}
	if !reflect.DeepEqual(seen, want) {
		t.Errorf("requests = %v, want %v", seen, want)
	}
	if len(got) != 3 {
		t.Errorf("got %d results, want 3", len(got))
	}
	if _, ok := got[Key(pkgs[3])]; ok {
		t.Error("Packagist package should be absent")
	}
}
