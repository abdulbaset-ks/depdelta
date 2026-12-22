package analyze

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/registry"
)

// Code inspection supports npm, PyPI and crates.io. Packages of other
// ecosystems are skipped quietly; Bun lockfiles hold npm packages and are
// inspected like any npm lockfile.
func TestInspectSkipsUnsupportedEcosystems(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path)
		mu.Unlock()
		http.NotFound(w, r)
	}))
	defer srv.Close()
	reg := &registry.Client{NpmURL: srv.URL, PyPIURL: srv.URL, CratesURL: srv.URL, HTTP: registry.NewClient().HTTP}

	pair := func(format lockfile.Format, name, from, to string) Input {
		eco := format.Ecosystem()
		mk := func(v string) *lockfile.Lockfile {
			return &lockfile.Lockfile{Path: string(format), Format: format, Ecosystem: eco,
				Packages: []lockfile.Package{{Name: name, Version: v, Ecosystem: eco}}}
		}
		return Input{Before: mk(from), After: mk(to)}
	}
	inputs := []Input{
		pair(lockfile.FormatGemfile, "rack", "2.2.8", "3.0.9"),
		pair(lockfile.FormatComposer, "guzzlehttp/guzzle", "7.4.5", "7.8.1"),
		pair(lockfile.FormatNuGet, "Newtonsoft.Json", "12.0.3", "13.0.3"),
		pair(lockfile.FormatGradle, "org.slf4j:slf4j-api", "2.0.7", "2.0.9"),
		pair(lockfile.FormatBun, "lodash", "4.17.20", "4.17.21"),
	}
	res, err := Run(context.Background(), inputs, Options{Registry: reg, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(asked)
	if want := []string{"/lodash/4.17.20", "/lodash/4.17.21"}; !reflect.DeepEqual(asked, want) {
		t.Errorf("registry requests = %v, want %v", asked, want)
	}
	// Only the two lodash downloads failed; the other ecosystems add nothing.
	if want := []string{"2 package versions are not in the registry, such as private packages, and were not inspected"}; !reflect.DeepEqual(res.Notes, want) {
		t.Errorf("notes = %q, want %q", res.Notes, want)
	}
	for _, f := range res.Files {
		if len(f.Changes) != 1 || f.Changes[0].Inspection != nil {
			t.Errorf("%s: changes = %+v, want one change without an inspection verdict", f.Path, f.Changes)
		}
	}
}
