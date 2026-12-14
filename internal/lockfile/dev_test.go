package lockfile

import (
	"reflect"
	"sort"
	"testing"
)

// devIDs lists the packages marked dev, sorted.
func devIDs(lf *Lockfile) []string {
	var out []string
	for _, p := range lf.Packages {
		if p.Dev {
			out = append(out, p.Name+"@"+p.Version)
		}
	}
	sort.Strings(out)
	return out
}

func TestDevScope(t *testing.T) {
	cases := []struct {
		file string
		// dev lists every package that must be marked dev; all others must not be.
		dev []string
	}{
		// devOptional (fsevents) is also an optional runtime dependency,
		// installed without dev dependencies, so it is not dev-only. debug
		// 2.6.9 is dev under jest but runtime under express.
		{"dev/npm/package-lock.json", []string{"jest@29.7.0", "ms@2.1.3"}},
		{"dev/npm-v1/package-lock.json", []string{"mocha@10.2.0", "ms@2.1.3"}},
		// picocolors has no dev key: both sides need it.
		{"dev/pnpm-v6/pnpm-lock.yaml", []string{"tinyspy@2.2.0", "vitest@1.0.0"}},
		// picocolors is shared with chalk (runtime); ms comes from a
		// workspace package; the alias resolves to string-width; pnpm-only
		// is reachable from nothing and stays unknown.
		{"dev/pnpm-v9/pnpm-lock.yaml", []string{"@types/node@20.0.0", "string-width@4.2.3", "tinyspy@2.2.0", "vitest@1.0.0"}},
		// idna is in both sections.
		{"dev/pipfile/Pipfile.lock", []string{"pytest@8.3.3"}},
		// colorama is in main and dev; sphinx only in non-main groups.
		{"dev/poetry/poetry.lock", []string{"pytest@8.3.3", "sphinx@8.1.3"}},
		{"dev/poetry-old/poetry.lock", []string{"pytest@7.4.0"}},
		// idna is needed by requests too; pyyaml is an extra, so runtime.
		{"dev/uv/uv.lock", []string{"colorama@0.4.6", "pluggy@1.5.0", "pytest@8.3.3", "ruff@0.8.0"}},
		// debug is a direct devDependency, but express needs the same
		// hoisted copy; tinyspy is transitive, so unknown.
		{"dev/bun/bun.lock", []string{"typescript@5.6.3", "vitest@1.0.0"}},
		// Formats without a marker never claim dev.
		{"yarn-classic/new/yarn.lock", nil},
		{"yarn-berry/new/yarn.lock", nil},
		{"cargo/new/Cargo.lock", nil},
		{"gomod/new/go.mod", nil},
		{"nuget/new/packages.lock.json", nil},
		{"gemfile/new/Gemfile.lock", nil},
		{"gradle/new/gradle.lockfile", nil},
		{"requirements/new/requirements.txt", nil},
		// The pnpm document that locks pnpm itself is not the project's.
		{"pnpm-v12/pnpm-lock.yaml", nil},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			lf := parseFixture(t, c.file)
			if got := devIDs(lf); !reflect.DeepEqual(got, c.dev) {
				t.Errorf("dev = %v, want %v", got, c.dev)
			}
		})
	}
}

func TestDevScopeIncompleteGraph(t *testing.T) {
	// A runtime reference with no snapshot could lead to any package, so
	// nothing is called dev-only.
	pnpm := `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      missing:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      vitest:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  vitest@1.0.0:
    resolution: {integrity: x}
snapshots:
  vitest@1.0.0: {}
`
	lf, err := Parse("pnpm-lock.yaml", FormatPnpm, []byte(pnpm))
	if err != nil {
		t.Fatal(err)
	}
	if got := devIDs(lf); got != nil {
		t.Errorf("pnpm dev = %v, want none", got)
	}
	// A pnpm v9 lockfile without snapshots has no graph to walk.
	noSnap := `lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      vitest:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  vitest@1.0.0:
    resolution: {integrity: x}
`
	if lf, err = Parse("pnpm-lock.yaml", FormatPnpm, []byte(noSnap)); err != nil {
		t.Fatal(err)
	}
	if got := devIDs(lf); got != nil {
		t.Errorf("pnpm without snapshots dev = %v, want none", got)
	}
	uv := `version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "gone" }]
[package.dev-dependencies]
dev = [{ name = "pytest" }]
[[package]]
name = "pytest"
version = "8.3.3"
source = { registry = "https://pypi.org/simple" }
`
	if lf, err = Parse("uv.lock", FormatUv, []byte(uv)); err != nil {
		t.Fatal(err)
	}
	if got := devIDs(lf); got != nil {
		t.Errorf("uv dev = %v, want none", got)
	}
}

func TestDevScopeDedupe(t *testing.T) {
	// One runtime occurrence makes the package runtime, in either order.
	for _, data := range []string{
		`{"default":{"idna":{"version":"==3.10"}},"develop":{"idna":{"version":"==3.10"}}}`,
		`{"develop":{"idna":{"version":"==3.10"}},"default":{"idna":{"version":"==3.10"}}}`,
	} {
		lf, err := Parse("Pipfile.lock", FormatPipfile, []byte(data))
		if err != nil {
			t.Fatal(err)
		}
		if p := find(lf, "idna", "3.10"); p == nil || p.Dev {
			t.Errorf("%s: idna = %+v, want runtime", data, p)
		}
	}
	// A dev copy nested under a dev tool and a runtime copy elsewhere.
	data := `{"lockfileVersion":3,"packages":{"":{},
		"node_modules/a/node_modules/x":{"version":"1.0.0","dev":true},
		"node_modules/x":{"version":"1.0.0"}}}`
	lf, err := Parse("package-lock.json", FormatNpm, []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if p := find(lf, "x", "1.0.0"); p == nil || p.Dev {
		t.Errorf("x = %+v, want runtime", p)
	}
}

func TestPoetryDev(t *testing.T) {
	cases := []struct {
		category string
		groups   []string
		want     bool
	}{
		{"", nil, false},
		{"main", nil, false},
		{"dev", nil, true},
		{"", []string{"main"}, false},
		{"", []string{"dev"}, true},
		{"", []string{"test", "docs"}, true},
		{"", []string{"dev", "main"}, false},
		// Groups win over a stale category.
		{"dev", []string{"main"}, false},
	}
	for _, c := range cases {
		if got := poetryDev(c.category, c.groups); got != c.want {
			t.Errorf("poetryDev(%q, %v) = %v, want %v", c.category, c.groups, got, c.want)
		}
	}
}
