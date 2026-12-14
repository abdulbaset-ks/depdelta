package analyze

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/registry"
)

// npmServer serves every requested version of a package as a small,
// harmless tarball.
func npmServer(t *testing.T) *httptest.Server {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte(`module.exports = 1;` + "\n")
	if err := tw.WriteHeader(&tar.Header{Name: "package/index.js", Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	tw.Write(body)
	tw.Close()
	gz.Close()
	tgz := buf.Bytes()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".tgz") {
			w.Write(tgz)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"dist":{"tarball":"` + srv.URL + r.URL.Path + `.tgz"}}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A bug in the inspector on one package must not stop the run: that
// package goes uninspected and the report says so.
func TestInspectorFailureBecomesNote(t *testing.T) {
	srv := npmServer(t)
	reg := &registry.Client{NpmURL: srv.URL, PyPIURL: srv.URL, CratesURL: srv.URL, HTTP: registry.NewClient().HTTP}
	mk := func(v string) *lockfile.Lockfile {
		return &lockfile.Lockfile{Path: "package-lock.json", Format: lockfile.FormatNpm, Ecosystem: lockfile.Npm,
			Packages: []lockfile.Package{{Name: "left-pad", Version: v, Ecosystem: lockfile.Npm}}}
	}
	inputs := []Input{{Before: mk("1.0.0"), After: mk("1.1.0")}}

	for _, tc := range []struct {
		step string
		note string
	}{
		{"scan", "the code inspector failed on 2 package versions, which were not inspected; please report this"},
		{"verdict", "the code inspector failed to judge 1 change, which has no inspection verdict; please report this"},
	} {
		t.Run(tc.step, func(t *testing.T) {
			inspectHook = func(step string) {
				if step == tc.step {
					panic("boom")
				}
			}
			t.Cleanup(func() { inspectHook = nil })
			res, err := Run(context.Background(), inputs, Options{Registry: reg, Now: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			if want := []string{tc.note}; !reflect.DeepEqual(res.Notes, want) {
				t.Errorf("notes = %q, want %q", res.Notes, want)
			}
			for _, f := range res.Files {
				if len(f.Changes) != 1 || f.Changes[0].Inspection != nil {
					t.Errorf("changes = %+v, want one uninspected change", f.Changes)
				}
			}
		})
	}
}
