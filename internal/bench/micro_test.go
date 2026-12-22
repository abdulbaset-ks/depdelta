//go:build bench

package bench

// Micro-benchmarks of the parts of depdelta that use no network, on the
// large inputs prepared by mkscenarios.sh:
//
//	BENCH_DIR=... go test -tags bench ./internal/bench -run '^$' -bench . -benchmem -count 6

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/depsdev"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/inspect"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
	"github.com/abdulbaset-ks/depdelta/internal/registry"
	"github.com/abdulbaset-ks/depdelta/internal/report"
)

func readFile(b *testing.B, path string) []byte {
	b.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		b.Fatal(err)
	}
	return data
}

func parse(b *testing.B, name string, data []byte) *lockfile.Lockfile {
	b.Helper()
	format, ok := lockfile.Detect(name)
	if !ok {
		b.Fatalf("%s: unknown lockfile", name)
	}
	lf, err := lockfile.Parse(name, format, data)
	if err != nil {
		b.Fatal(err)
	}
	if len(lf.Packages) == 0 {
		b.Fatalf("%s: no packages", name)
	}
	return lf
}

// scenarioLockfile reads one side ("base" or "head") of a scenario.
func scenarioLockfile(b *testing.B, scenario, rev, name string) []byte {
	b.Helper()
	data, err := exec.Command("git", "-C", filepath.Join(benchDir(b), "scenarios", scenario), "show", rev+":"+name).Output()
	if err != nil {
		b.Fatal(err)
	}
	return data
}

func BenchmarkParse(b *testing.B) {
	dir := benchDir(b)
	for _, path := range []string{
		"scenarios/npm-large/package-lock.json", "scenarios/pnpm-large/pnpm-lock.yaml",
		"micro/yarn.lock", "scenarios/python/uv.lock", "micro/poetry.lock",
		"scenarios/python/requirements.txt", "scenarios/multi/rust/Cargo.lock", "scenarios/multi/go/go.mod",
	} {
		b.Run(filepath.Base(path), func(b *testing.B) {
			data := readFile(b, filepath.Join(dir, path))
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				parse(b, filepath.Base(path), data)
			}
		})
	}
}

var diffInputs = []struct{ scenario, file string }{
	{"npm-large", "package-lock.json"}, {"pnpm-large", "pnpm-lock.yaml"}, {"python", "uv.lock"}, {"multi", "rust/Cargo.lock"},
}

func BenchmarkDiff(b *testing.B) {
	for _, in := range diffInputs {
		b.Run(in.scenario, func(b *testing.B) {
			name := filepath.Base(in.file)
			before := parse(b, name, scenarioLockfile(b, in.scenario, "base", in.file))
			after := parse(b, name, scenarioLockfile(b, in.scenario, "head", in.file))
			b.ReportAllocs()
			for b.Loop() {
				diff.Compute(before, after)
			}
		})
	}
}

// BenchmarkReport renders the full npm-large analysis, replayed once
// without network delays.
func BenchmarkReport(b *testing.B) {
	c, err := loadCassette(benchDir(b), "npm-large")
	if err != nil {
		b.Fatal(err)
	}
	rp := newReplayer(c, netModel{})
	orig := http.DefaultTransport
	http.DefaultTransport = rp
	defer func() { http.DefaultTransport = orig }()
	name := "package-lock.json"
	res, err := analyze.Run(context.Background(), []analyze.Input{{
		Before: parse(b, name, scenarioLockfile(b, "npm-large", "base", name)),
		After:  parse(b, name, scenarioLockfile(b, "npm-large", "head", name)),
	}}, analyze.Options{OSV: osv.NewClient(osv.DefaultURL), DepsDev: depsdev.NewClient(depsdev.DefaultURL), Registry: registry.NewClient()})
	if err != nil {
		b.Fatal(err)
	}
	if len(rp.problems) > 0 {
		b.Fatal(rp.problems[0])
	}
	d := report.Data{Result: res, Now: c.Now}
	for _, f := range []struct {
		name   string
		render func(io.Writer) error
	}{
		{"text", func(w io.Writer) error { return report.Text(w, d, report.TextOptions{}) }},
		{"text-verbose", func(w io.Writer) error { return report.Text(w, d, report.TextOptions{Verbose: true}) }},
		{"markdown", func(w io.Writer) error { return report.Markdown(w, d) }},
		{"json", func(w io.Writer) error { return report.JSON(w, d) }},
		{"sarif", func(w io.Writer) error { return report.SARIF(w, d) }},
	} {
		b.Run(f.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := f.render(io.Discard); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkInspect unpacks and scans large legitimate archives.
func BenchmarkInspect(b *testing.B) {
	for _, name := range []string{
		"typescript-5.6.3.tgz", "lodash-4.17.21.tgz", "next-15.0.3.tgz", "django-5.1.4.tar.gz", "setuptools-75.6.0-py3-none-any.whl",
	} {
		data := readFile(b, filepath.Join(benchDir(b), "archives", name))
		eco := lockfile.Npm
		if !strings.HasSuffix(name, ".tgz") {
			eco = lockfile.PyPI
		}
		read := func() *inspect.Contents {
			if filepath.Ext(name) == ".whl" {
				return inspect.ReadZip(bytes.NewReader(data), int64(len(data)), eco, inspect.DefaultLimits)
			}
			return inspect.ReadTar(bytes.NewReader(data), eco, inspect.DefaultLimits)
		}
		c := read()
		var size, code int64
		for _, f := range c.Files {
			size += f.Size
			code += int64(len(f.Data))
		}
		b.Run("unpack/"+name, func(b *testing.B) {
			b.SetBytes(size)
			b.ReportAllocs()
			for b.Loop() {
				read()
			}
		})
		b.Run("scan/"+name, func(b *testing.B) {
			b.SetBytes(code)
			b.ReportAllocs()
			for b.Loop() {
				inspect.Inspect(context.Background(), c)
			}
		})
	}
}
