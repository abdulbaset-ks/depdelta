package analyze

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/registry"
)

// A release that was not inspected as a whole must not look like a clean one,
// whatever its author does to use up the time or to confuse the names.
func TestWheelsNotInspected(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("x/__init__.py")
	_, _ = w.Write([]byte("a = 1\n"))
	zw.Close()
	small := buf.Bytes()
	large := append(bytes.Repeat([]byte("#"), 2<<20), small...)
	var many []string
	for i := range 20 {
		many = append(many, fmt.Sprintf("x-1-cp3%d-cp3%d-win_amd64.whl", i, i))
	}
	for _, tc := range []struct {
		name  string
		files []string
		data  []byte
		kind  string
		sum   string
		limit time.Duration
		want  string
	}{
		{"all read", []string{"x-1-cp313-cp313-win_amd64.whl", "x-1-cp312-cp312-win_amd64.whl"}, small, "bdist_wheel", "", 0, ""},
		{"out of time", many, small, "bdist_wheel", "", -1, "of its 20 wheels"},
		{"same name twice", []string{"x-1-cp313-cp313-win_amd64.whl", "x-1-cp313-cp313-win_amd64.whl"}, small, "bdist_wheel", "", 0, "listed twice"},
		{"large source zip with a wrong digest", []string{"x-1.zip"}, large, "sdist", strings.Repeat("0", 64), 0, "digest"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/json") {
				http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(tc.data))
				return
			}
			sum := tc.sum
			if sum == "" {
				sum = fmt.Sprintf("%x", sha256.Sum256(tc.data))
			}
			var files []string
			for _, f := range tc.files {
				files = append(files, fmt.Sprintf(`{"packagetype":"%s","filename":"%s","url":"http://%s/%s","size":%d,"digests":{"sha256":"%s"}}`, tc.kind, f, r.Host, f, len(tc.data), sum))
			}
			fmt.Fprintf(w, `{"urls":[%s]}`, strings.Join(files, ","))
		}))
		lock := &lockfile.Lockfile{Path: "poetry.lock", Format: lockfile.FormatPoetry, Ecosystem: lockfile.PyPI,
			Packages: []lockfile.Package{{Name: "x", Version: "1", Ecosystem: lockfile.PyPI}}}
		reg := &registry.Client{PyPIURL: srv.URL, HTTP: registry.NewClient().HTTP, MoreWheels: tc.limit}
		res, err := Run(context.Background(), []Input{{Before: &lockfile.Lockfile{Path: "poetry.lock", Format: lockfile.FormatPoetry, Ecosystem: lockfile.PyPI}, After: lock}}, Options{Registry: reg})
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		c := res.Files[0].Changes[0]
		if got := fmt.Sprint(c.NotInspected); (len(c.NotInspected) > 0) != (tc.want != "") || !strings.Contains(got, tc.want) || c.HasFlag(FlagNotInspected) != (tc.want != "") {
			t.Errorf("%s: not inspected %s, want %q", tc.name, got, tc.want)
		}
	}
}
