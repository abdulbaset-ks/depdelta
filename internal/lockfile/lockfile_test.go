package lockfile

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func parseFixture(t *testing.T, rel string) *Lockfile {
	t.Helper()
	path := filepath.Join("..", "..", "testdata", filepath.FromSlash(rel))
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	format, ok := Detect(path)
	if !ok {
		t.Fatalf("Detect(%q) failed", path)
	}
	lf, err := Parse(path, format, data)
	if err != nil {
		t.Fatalf("Parse(%q): %v", path, err)
	}
	return lf
}

func ids(lf *Lockfile) []string {
	out := make([]string, 0, len(lf.Packages))
	for _, p := range lf.Packages {
		out = append(out, p.Name+"@"+p.Version)
	}
	return out
}

func find(lf *Lockfile, name, version string) *Package {
	for i := range lf.Packages {
		if lf.Packages[i].Name == name && lf.Packages[i].Version == version {
			return &lf.Packages[i]
		}
	}
	return nil
}

// The same dependency tree, written by yarn 1, yarn 4 and pnpm 7, 8 and 9.
var jsTree = []string{
	"@babel/code-frame@7.22.13",
	"@babel/helper-validator-identifier@7.29.17",
	"@babel/highlight@7.25.9",
	"ansi-styles@3.2.1",
	"chalk@2.4.2",
	"color-convert@1.9.3",
	"color-name@1.1.3",
	"escape-string-regexp@1.0.5",
	"has-flag@3.0.0",
	"js-tokens@4.0.0",
	"lodash@4.17.21",
	"lru-cache@6.0.0",
	"picocolors@1.1.1",
	"semver@7.5.1",
	"supports-color@5.5.0",
	"yallist@4.0.0",
}

func TestJavaScriptLockfilesAgree(t *testing.T) {
	for _, f := range []string{
		"yarn-classic/new/yarn.lock",
		"yarn-berry/new/yarn.lock",
		"pnpm-v9/new/pnpm-lock.yaml",
		"pnpm-v6/pnpm-lock.yaml",
		"pnpm-v5/pnpm-lock.yaml",
	} {
		t.Run(f, func(t *testing.T) {
			lf := parseFixture(t, f)
			if lf.Ecosystem != Npm {
				t.Errorf("ecosystem = %s", lf.Ecosystem)
			}
			if got := ids(lf); !reflect.DeepEqual(got, jsTree) {
				t.Errorf("packages =\n%v\nwant\n%v", got, jsTree)
			}
			if len(lf.Warnings) != 0 {
				t.Errorf("unexpected warnings: %v", lf.Warnings)
			}
		})
	}
}

func TestPnpmMultiDocument(t *testing.T) {
	// pnpm 12 locks itself in a first YAML document.
	lf := parseFixture(t, "pnpm-v12/pnpm-lock.yaml")
	var got []string
	hasPnpm := false
	for _, id := range ids(lf) {
		if strings.HasPrefix(id, "pnpm@") {
			hasPnpm = true
		}
		if strings.HasPrefix(id, "pnpm@") || strings.HasPrefix(id, "@pnpm/") {
			continue
		}
		got = append(got, id)
	}
	if !hasPnpm {
		t.Error("the pnpm package from the first document is missing")
	}
	if !reflect.DeepEqual(got, jsTree) {
		t.Errorf("packages =\n%v\nwant\n%v", got, jsTree)
	}
}

func TestNpmV3(t *testing.T) {
	lf := parseFixture(t, "npm/new/package-lock.json")
	if len(lf.Packages) != 79 {
		t.Errorf("got %d packages, want 79", len(lf.Packages))
	}
	esb := find(lf, "esbuild", "0.19.0")
	if esb == nil || !esb.InstallScript || esb.License != "MIT" {
		t.Errorf("esbuild = %+v, want install script and MIT license", esb)
	}
	if p := find(lf, "string-width", "4.2.3"); p == nil {
		t.Error("aliased string-width-cjs should resolve to string-width@4.2.3")
	}
	if p := find(lf, "string-width-cjs", "4.2.3"); p != nil {
		t.Error("alias name must not be reported")
	}
	if p := find(lf, "express", "4.17.1"); p == nil || p.InstallScript {
		t.Errorf("express = %+v", p)
	}
}

func TestNpmV1(t *testing.T) {
	lf := parseFixture(t, "npm-v1/package-lock.json")
	// v1 writes git and file: dependencies as their version.
	want := []string{"gitdep@git+https://github.com/example/gitdep#abc123", "local-thing@path:../local-thing", "lodash@4.17.15", "minimist@0.0.8", "minimist@1.2.0", "mkdirp@0.5.1", "string-width@4.2.3"}
	if got := ids(lf); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if p := find(lf, "gitdep", "git+https://github.com/example/gitdep#abc123"); p == nil || p.Source != p.Version {
		t.Errorf("gitdep = %+v, want its source", p)
	}
	if len(lf.Warnings) != 0 {
		t.Errorf("warnings = %v", lf.Warnings)
	}
}

func TestPython(t *testing.T) {
	cases := []struct {
		file     string
		want     []string
		warnings int
	}{
		{"requirements/new/requirements.txt", []string{"django@4.2.17", "flask@>=2.0", "mylib@https://example.com/mylib-1.0.tar.gz", "pyyaml@6.0.1", "requests@2.32.3", "zope-interface@6.1"}, 2},
		{"requirements/old/requirements.txt", []string{"django@3.2.10", "flask@>=2.0", "pyyaml@5.3.1", "requests@2.25.0"}, 2},
		{"pipfile/new/Pipfile.lock", []string{"jinja2@3.1.4", "pytest@8.3.3", "tool@git+https://github.com/example/tool.git#abc123", "urllib3@2.2.2"}, 0},
		{"poetry/new/poetry.lock", []string{"certifi@2026.11.20", "charset-normalizer@3.5.3", "idna@3.20", "jinja2@3.1.4", "markupsafe@3.0.4", "pyyaml@6.0.1", "requests@2.32.3", "urllib3@2.6.3"}, 0},
		{"uv/new/uv.lock", []string{"certifi@2026.11.20", "charset-normalizer@3.5.3", "idna@3.20", "idna@3.22", "jinja2@3.1.4", "markupsafe@3.0.4", "pyyaml@6.0.1", "requests@2.32.3", "urllib3@2.6.3", "urllib3@2.8.0"}, 0},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			lf := parseFixture(t, c.file)
			if lf.Ecosystem != PyPI {
				t.Errorf("ecosystem = %s", lf.Ecosystem)
			}
			if got := ids(lf); !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
			if len(lf.Warnings) != c.warnings {
				t.Errorf("warnings = %v, want %d", lf.Warnings, c.warnings)
			}
		})
	}
}

func TestGoMod(t *testing.T) {
	lf := parseFixture(t, "gomod/new/go.mod")
	want := []string{"github.com/exact/name@v1.0.1", "github.com/gin-gonic/gin@v1.9.1", "golang.org/x/net@v0.33.0", "golang.org/x/text@v0.21.0"}
	if got := ids(lf); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	// The replace with ./tools is the project's own code.
	if len(lf.Warnings) != 0 {
		t.Errorf("warnings = %v", lf.Warnings)
	}
}

func TestCargo(t *testing.T) {
	lf := parseFixture(t, "cargo/new/Cargo.lock")
	want := []string{"mygit@0123456789abcdef", "smallvec@1.13.2", "time@0.3.36"}
	if got := ids(lf); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if p := find(lf, "mygit", "0123456789abcdef"); p == nil || p.Source != "git+https://github.com/example/mygit#0123456789abcdef" {
		t.Errorf("mygit = %+v", p)
	}
	if len(lf.Warnings) != 0 {
		t.Errorf("warnings = %v", lf.Warnings)
	}
}

func TestDetect(t *testing.T) {
	cases := map[string]Format{
		"package-lock.json":             FormatNpm,
		"a/b/npm-shrinkwrap.json":       FormatNpm,
		"web/yarn.lock":                 FormatYarn,
		"pnpm-lock.yaml":                FormatPnpm,
		"requirements.txt":              FormatRequirements,
		"requirements/dev.txt":          FormatRequirements,
		`py\requirements\test.txt`:      FormatRequirements,
		"docs/notes.txt":                "",
		"requirements-notes/x.txt":      "",
		"dev-requirements.txt":          FormatRequirements,
		"requirements-test.TXT":         FormatRequirements,
		"Pipfile.lock":                  FormatPipfile,
		"poetry.lock":                   FormatPoetry,
		"uv.lock":                       FormatUv,
		"svc/go.mod":                    FormatGoMod,
		"go.sum":                        "",
		"Cargo.lock":                    FormatCargo,
		"package.json":                  "",
		`C:\repo\web\package-lock.json`: FormatNpm,
	}
	for path, want := range cases {
		got, ok := Detect(path)
		if got != want || ok != (want != "") {
			t.Errorf("Detect(%q) = %q, %v; want %q", path, got, ok, want)
		}
	}
}

func TestParseEmpty(t *testing.T) {
	for _, f := range Formats() {
		lf, err := Parse("x", Format(f), nil)
		if err != nil || len(lf.Packages) != 0 {
			t.Errorf("%s: empty input gave %v, %v", f, lf, err)
		}
	}
}

func TestParseErrors(t *testing.T) {
	bad := map[Format]string{
		FormatNpm:     "{not json",
		FormatPnpm:    "packages: [unclosed",
		FormatPoetry:  "[[package]\nname=",
		FormatCargo:   "[[package]\nname=",
		FormatUv:      "[[package]\nname=",
		FormatGoMod:   "module x\nrequire (\n\tfoo",
		FormatPipfile: "[]",
		FormatYarn:    "lodash@^4:\n  version \"4.17.21\"\ngarbage line\n",
	}
	for f, data := range bad {
		if _, err := Parse("x", f, []byte(data)); err == nil {
			t.Errorf("%s: expected an error", f)
		}
	}
}

func TestCRLF(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "yarn-classic", "new", "yarn.lock"))
	if err != nil {
		t.Fatal(err)
	}
	crlf := strings.ReplaceAll(string(data), "\n", "\r\n")
	lf, err := Parse("yarn.lock", FormatYarn, []byte(crlf))
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(lf); !reflect.DeepEqual(got, jsTree) {
		t.Errorf("CRLF yarn.lock parsed differently: %v", got)
	}
	req := "Django==4.2.17\r\nrequests==2.32.3 \\\r\n    --hash=sha256:x\r\n"
	lf, err = Parse("requirements.txt", FormatRequirements, []byte(req))
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(lf); !reflect.DeepEqual(got, []string{"django@4.2.17", "requests@2.32.3"}) {
		t.Errorf("CRLF requirements parsed as %v", got)
	}
}

func TestPnpmKey(t *testing.T) {
	cases := map[string][2]string{
		"/lodash/4.17.21":                                {"lodash", "4.17.21"},
		"/@babel/core/7.0.0":                             {"@babel/core", "7.0.0"},
		"/@babel/plugin-x/7.1.0_@babel+core@7.0.0":       {"@babel/plugin-x", "7.1.0"},
		"/react-dom/18.2.0_react@18.2.0":                 {"react-dom", "18.2.0"},
		"/lodash@4.17.21":                                {"lodash", "4.17.21"},
		"/@types/node@20.1.0(typescript@5.0.0)":          {"@types/node", "20.1.0"},
		"@scope/pkg@1.0.0-beta.1":                        {"@scope/pkg", "1.0.0-beta.1"},
		"left-pad@1.3.0":                                 {"left-pad", "1.3.0"},
		"pkg@https://codeload.github.com/x/y/tar.gz/abc": {"", ""},
		"pkg@file:../pkg":                                {"", ""},
	}
	for key, want := range cases {
		n, v := parsePnpmKey(key)
		if n != want[0] || v != want[1] {
			t.Errorf("parsePnpmKey(%q) = %q, %q; want %q, %q", key, n, v, want[0], want[1])
		}
	}
}

func TestNormalizePyPI(t *testing.T) {
	for in, want := range map[string]string{
		"Django": "django", "zope.interface": "zope-interface", "Foo__Bar": "foo-bar", "a-_.b": "a-b",
	} {
		if got := normalizePyPI(in); got != want {
			t.Errorf("normalizePyPI(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestToolAndTransitive(t *testing.T) {
	jsDirect := []string{"@babel/code-frame@7.22.13", "lodash@4.17.21", "semver@7.5.1"}
	cases := []struct {
		file string
		tool Tool
		// direct lists the packages not marked transitive.
		direct     []string
		transitive int
	}{
		{"npm/new/package-lock.json", ToolNpm, []string{"esbuild@0.19.0", "express@4.17.1", "lodash@4.17.21", "string-width@4.2.3"}, 75},
		{"npm-v1/package-lock.json", ToolNpm, []string{"gitdep@git+https://github.com/example/gitdep#abc123", "local-thing@path:../local-thing", "lodash@4.17.15", "minimist@0.0.8", "minimist@1.2.0", "mkdirp@0.5.1", "string-width@4.2.3"}, 0}, // v1 does not say
		{"yarn-classic/new/yarn.lock", ToolYarn, jsTree, 0}, // Yarn 1 does not say
		{"yarn-berry/new/yarn.lock", ToolYarnBerry, jsDirect, 13},
		{"pnpm-v9/new/pnpm-lock.yaml", ToolPnpm, jsDirect, 13},
		{"pnpm-v6/pnpm-lock.yaml", ToolPnpm, jsDirect, 13},
		{"pnpm-v5/pnpm-lock.yaml", ToolPnpm, jsDirect, 13},
		{"pnpm-v12/pnpm-lock.yaml", ToolPnpm, jsDirect, 30},
		{"requirements/new/requirements.txt", ToolPip, []string{"django@4.2.17", "flask@>=2.0", "mylib@https://example.com/mylib-1.0.tar.gz", "pyyaml@6.0.1", "requests@2.32.3", "zope-interface@6.1"}, 0},
		{"pipfile/new/Pipfile.lock", ToolPipenv, []string{"jinja2@3.1.4", "pytest@8.3.3", "tool@git+https://github.com/example/tool.git#abc123", "urllib3@2.2.2"}, 0},
		{"uv/new/uv.lock", ToolUv, []string{"jinja2@3.1.4", "pyyaml@6.0.1", "requests@2.32.3"}, 7},
		{"gomod/new/go.mod", ToolGo, []string{"github.com/exact/name@v1.0.1", "github.com/gin-gonic/gin@v1.9.1", "golang.org/x/net@v0.33.0"}, 1},
		{"cargo/new/Cargo.lock", ToolCargo, []string{"mygit@0123456789abcdef", "smallvec@1.13.2", "time@0.3.36"}, 0},
		{"nuget/new/packages.lock.json", ToolNuGet, []string{"Newtonsoft.Json@13.0.3", "Serilog@3.1.1"}, 4},
		{"bun/new/bun.lock", ToolBun, []string{"@babel/code-frame@7.22.13", "local-config@path:../config", "lodash@4.17.21", "semver@7.5.1", "string-width@4.2.3", "tiny-utils@5e1f2a3"}, 13},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			lf := parseFixture(t, c.file)
			if lf.Tool != c.tool {
				t.Errorf("tool = %q, want %q", lf.Tool, c.tool)
			}
			var direct []string
			transitive := 0
			for _, p := range lf.Packages {
				if p.Transitive {
					transitive++
				} else {
					direct = append(direct, p.Name+"@"+p.Version)
				}
			}
			if !reflect.DeepEqual(direct, c.direct) || transitive != c.transitive {
				t.Errorf("direct = %v (%d transitive), want %v (%d transitive)", direct, transitive, c.direct, c.transitive)
			}
		})
	}
}

func TestTransitiveDedupe(t *testing.T) {
	// The same version installed at the top and nested under another
	// package is direct: the project depends on it.
	data := []byte(`{"lockfileVersion":3,"packages":{
		"":{"dependencies":{"ms":"^2.1.3","send":"^1.0.0"}},
		"node_modules/ms":{"version":"2.1.3"},
		"node_modules/send":{"version":"1.0.0"},
		"node_modules/send/node_modules/ms":{"version":"2.1.3"},
		"node_modules/send/node_modules/debug":{"version":"4.0.0"}}}`)
	lf, err := Parse("package-lock.json", FormatNpm, data)
	if err != nil {
		t.Fatal(err)
	}
	if p := find(lf, "ms", "2.1.3"); p == nil || p.Transitive {
		t.Errorf("ms = %+v, want direct", p)
	}
	if p := find(lf, "debug", "4.0.0"); p == nil || !p.Transitive {
		t.Errorf("debug = %+v, want transitive", p)
	}
}

func TestUnsafeNamesAreUnreadable(t *testing.T) {
	data := []byte(`{"lockfileVersion": 3, "packages": {"": {},
		"node_modules/good": {"version": "1.0.0"},
		"node_modules/evil\u202egnp": {"version": "1.0.0"},
		"node_modules/fine": {"version": "2.0.0\u001b[2K"},
		"node_modules/ok": {"version": "2.0.0"}}}`)
	lf, err := Parse("package-lock.json", FormatNpm, data)
	if err != nil {
		t.Fatal(err)
	}
	// They stay in the list, escaped, so that a change that adds one shows.
	for _, want := range [][2]string{{`evil\u202egnp`, "1.0.0"}, {"fine", `2.0.0\x1b[2K`}} {
		if p := find(lf, want[0], want[1]); p == nil || !strings.HasPrefix(p.Source, Unreadable) {
			t.Errorf("%s: %+v", want[0], p)
		}
	}
	if len(lf.Packages) != 4 {
		t.Fatalf("packages: %+v", lf.Packages)
	}
	if len(lf.Warnings) != 1 || !strings.Contains(strings.Join(lf.Warnings, " "), `\u202e`) {
		t.Errorf("warnings: %q", lf.Warnings)
	}
	for _, s := range []string{"a\x1b[31m", "a\nb", "a\u200bb", "a\ufeff"} {
		if !unsafeText(s) {
			t.Errorf("%q should be unsafe", s)
		}
	}
	for _, s := range []string{"@scope/name", "org.apache:commons", "1.0.0-rc.1+build", "名前"} {
		if unsafeText(s) {
			t.Errorf("%q should be safe", s)
		}
	}
}

func TestSameName(t *testing.T) {
	cases := []struct {
		eco  Ecosystem
		a, b string
		want bool
	}{
		{PyPI, "Pillow", "pillow", true},
		{PyPI, "zope.interface", "Zope_Interface", true},
		{NuGet, "Newtonsoft.Json", "newtonsoft.json", true},
		{Packagist, "Symfony/HTTP-Kernel", "symfony/http-kernel", true},
		{Npm, "React", "react", false},
		{Go, "github.com/A/b", "github.com/a/b", false},
	}
	for _, c := range cases {
		if got := SameName(c.eco, c.a, c.b); got != c.want {
			t.Errorf("SameName(%s, %q, %q) = %v", c.eco, c.a, c.b, got)
		}
	}
}

func TestDirectVersionAndAliases(t *testing.T) {
	transitive := func(lf *Lockfile) map[string]bool {
		out := map[string]bool{}
		for _, p := range lf.Packages {
			out[p.Name+"@"+p.Version] = p.Transitive
		}
		return out
	}
	pnpm := []byte(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      x:
        specifier: ^2.0.0
        version: 2.0.0
      foo:
        specifier: npm:bar@^1.0.0
        version: bar@1.0.0
      y:
        specifier: ^1.0.0
        version: 1.0.0(react@18.2.0)
packages:
  x@2.0.0: {}
  x@1.0.0: {}
  bar@1.0.0: {}
  y@1.0.0: {}
`)
	lf, err := Parse("pnpm-lock.yaml", FormatPnpm, pnpm)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"x@2.0.0": false, "x@1.0.0": true, "bar@1.0.0": false, "y@1.0.0": false}
	if got := transitive(lf); !reflect.DeepEqual(got, want) {
		t.Errorf("pnpm: %v, want %v", got, want)
	}

	berry := []byte(`__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    x: "npm:^2.0.0"
    foo: "npm:bar@^1.0.0"

"x@npm:^2.0.0":
  version: 2.0.0
  resolution: "x@npm:2.0.0"

"x@npm:^1.0.0":
  version: 1.0.0
  resolution: "x@npm:1.0.0"

"foo@npm:bar@^1.0.0":
  version: 1.0.0
  resolution: "bar@npm:1.0.0"
`)
	lf, err = Parse("yarn.lock", FormatYarn, berry)
	if err != nil {
		t.Fatal(err)
	}
	want = map[string]bool{"x@2.0.0": false, "x@1.0.0": true, "bar@1.0.0": false}
	if got := transitive(lf); !reflect.DeepEqual(got, want) {
		t.Errorf("yarn berry: %v, want %v", got, want)
	}
}

func TestBunWorkspacePin(t *testing.T) {
	data := []byte(`{"lockfileVersion": 1,
  "workspaces": {"": {"name": "root", "dependencies": {"react": "^18"}},
    "packages/app": {"name": "app", "dependencies": {"react": "^17"}}},
  "packages": {"react": ["react@18.2.0"], "app/react": ["react@17.0.2"], "react/loose": ["loose@1.0.0"]}}`)
	lf, err := Parse("bun.lock", FormatBun, data)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range lf.Packages {
		if want := p.Name == "loose"; p.Transitive != want {
			t.Errorf("%s %s transitive=%v", p.Name, p.Version, p.Transitive)
		}
	}
}

// Errors reach public comments and logs, and the file may not be a lockfile
// at all, so they must not repeat what it says.
func TestErrorsDoNotQuoteTheFile(t *testing.T) {
	for _, format := range Formats() {
		for _, body := range []string{
			"canary123 = canary123 = canary123\n",
			"canary123\ncanary123 canary123: [canary123\n",
			"\n\ncanary123: canary123: canary123\n",
			`{"canary123": canary123}`,
			`{"lockfileVersion":"canary123","packages":["canary123"],"version":"canary123","dependencies":"canary123","default":"canary123"}`,
			`{"lockfileVersion":1,"packages":{"canary123":[]}}`,
			`{"lockfileVersion":1,"packages":{"canary123":["canary123"]}}`,
			"__metadata:\n  version: 8\ncanary123:\n  - canary123\n",
			"module x\nrequire canary123\n",
			"[[package]]\nname = \"canary123\n",
			"[[package]]\nname = [\"canary123\"]\n",
			"GEM\n  specs:\n    canary123\n",
		} {
			if _, err := Parse("f", Format(format), []byte(body)); err != nil && strings.Contains(err.Error(), "canary") {
				t.Errorf("%s: %q: %v", format, body, err)
			}
		}
	}
	_, err := Parse("f", FormatNpm, []byte("{\n\"packages\": x}"))
	if want := "f: invalid package-lock JSON at line 2"; err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
}

func TestRequirementsManyContinuations(t *testing.T) {
	data := strings.Repeat("\\\n", 200_000) + "six==1.16.0 \\\n --hash=sha256:00"
	start := time.Now()
	lf, err := Parse("requirements.txt", FormatRequirements, []byte(data))
	if err != nil || len(lf.Packages) != 1 {
		t.Fatalf("packages = %+v, error %v", lf, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("joining 200,000 lines took %v", d)
	}
}
