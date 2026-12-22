//go:build bench

package bench

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/inspect"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// TestFindings writes every finding of every recorded archive to
// BENCH_FINDINGS_OUT, one line per archive, so that two versions of the
// inspector can be compared in more detail than the report shows.
func TestFindings(t *testing.T) {
	dir, out := benchDir(t), os.Getenv("BENCH_FINDINGS_OUT")
	if out == "" {
		t.Skip("BENCH_FINDINGS_OUT is not set")
	}
	w, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	seen := map[string]bool{}
	for _, sc := range listEnv("BENCH_SCENARIOS", allScenarios) {
		c, err := loadCassette(dir, sc)
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for k, e := range c.Entries {
			if url := strings.Fields(k)[1]; isArchive(url) && e.Status == http.StatusOK && !e.Omitted && !seen[url] {
				seen[url] = true
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for _, k := range keys {
			url := strings.Fields(k)[1]
			f, err := os.Open(filepath.Join(dir, "cassettes", "bodies", c.Entries[k].Body))
			if err != nil {
				t.Fatal(err)
			}
			eco := lockfile.PyPI
			switch {
			case strings.Contains(url, "npmjs.org"):
				eco = lockfile.Npm
			case strings.HasSuffix(url, ".crate"):
				eco = lockfile.CratesIO
			}
			var got *inspect.Contents
			if strings.HasSuffix(url, ".whl") || strings.HasSuffix(url, ".zip") {
				size, _ := f.Seek(0, io.SeekEnd)
				got = inspect.ReadZip(f, size, eco, inspect.DefaultLimits)
			} else {
				got = inspect.ReadTar(f, eco, inspect.DefaultLimits)
			}
			f.Close()
			findings, missed := inspect.Inspect(context.Background(), got)
			b, err := json.Marshal(map[string]any{"archive": url, "missed": missed, "findings": findings, "regions": regions(findings)})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(append(b, '\n')); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Logf("%d archives", len(seen))
}

// regions lists what the findings' JSON form leaves out.
func regions(fs []inspect.Finding) []int {
	var out []int
	for _, f := range fs {
		out = append(out, f.Region)
	}
	return out
}
