package lockfile

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// parseAtRoot parses a fixture as if it were at the root of the
// repository, as depdelta reads lockfiles from git.
func parseAtRoot(t *testing.T, rel string) *Lockfile {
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
	lf, err := Parse(filepath.Base(path), format, data)
	if err != nil {
		t.Fatal(err)
	}
	return lf
}

const (
	commitA = "0123456789abcdef0123456789abcdef01234567"
	commitB = "89abcdef0123456789abcdef0123456789abcdef"
)

// Every lockfile format returns git, URL and path dependencies as packages
// with a Source, instead of skipping them. Folders inside the repository
// (workspace members, local packages) are the project's own code and are
// left out; registry packages, also from company registries, keep an
// empty Source.
func TestNonRegistrySources(t *testing.T) {
	cases := []struct {
		file string
		// want maps each package name to "version | source".
		want     map[string]string
		warnings []string
	}{
		{
			file: "sources/npm/package-lock.json",
			want: map[string]string{
				"lodash":  "4.17.21 | ",
				"private": "3.0.0 | ", // a company registry with the registry layout
				"ghpkg":   "1.0.0 | ", // GitHub Packages
				"bundled": "1.0.0 | ",
				"gitdep":  commitA + " | git+ssh://github.com/acme/gitdep.git#" + commitA,
				// Credentials in the URL are removed; other parameters stay.
				"tarball": "https://cdn.example.com/tarball-1.0.0.tgz?v=1 | https://cdn.example.com/tarball-1.0.0.tgz?v=1",
				// The registry layout on another host, but package.json asked
				// for a URL: not a registry package.
				"mimic": "https://evil.example/mimic/-/mimic-1.0.0.tgz | https://evil.example/mimic/-/mimic-1.0.0.tgz",
				// A registry URL of another package or version.
				"swapped":  "https://registry.npmjs.org/other/-/other-9.9.9.tgz | https://registry.npmjs.org/other/-/other-9.9.9.tgz",
				"vendored": "file:vendor/vendored-2.0.0.tgz | file:vendor/vendored-2.0.0.tgz",
				"outside":  "path:../outside | path:../outside", // a link out of the repository
			},
		},
		{
			file: "sources/yarn-classic/yarn.lock",
			want: map[string]string{
				"lodash": "4.17.21 | ",
				"gitdep": commitA + " | git+https://github.com/acme/gitdep.git#" + commitA,
				// A GitHub archive is reported as the repository.
				"ghshort":  commitB + " | git+https://github.com/acme/ghshort#" + commitB,
				"mimic":    "https://evil.example/mimic/-/mimic-1.0.0.tgz | https://evil.example/mimic/-/mimic-1.0.0.tgz",
				"vendored": "file:vendor/vendored-2.0.0.tgz | file:vendor/vendored-2.0.0.tgz",
			},
		},
		{
			file: "sources/yarn-berry/yarn.lock",
			want: map[string]string{
				"lodash":  "4.17.21 | ",
				"gitdep":  commitA + " | git+https://github.com/acme/gitdep.git#" + commitA,
				"tarball": "https://cdn.example.com/tarball-1.0.0.tgz | https://cdn.example.com/tarball-1.0.0.tgz",
				"far":     "path:../far | path:../far",
			},
			warnings: []string{"skipped 1 entry built from a patch or a script (patch:, exec:)"},
		},
		{
			file: "sources/pnpm/pnpm-lock.yaml",
			want: map[string]string{
				"lodash":  "4.17.21 | ",
				"gitdep":  commitA + " | git+https://github.com/acme/gitdep#" + commitA,
				"giturl":  commitB + " | git+https://gitlab.com/acme/giturl.git#" + commitB,
				"tarball": "https://cdn.example.com/tarball-1.0.0.tgz | https://cdn.example.com/tarball-1.0.0.tgz",
				"far":     "path:../far | path:../far",
			},
		},
		{
			file: "sources/requirements/requirements.txt",
			want: map[string]string{
				"requests":       "2.32.3 | ",
				"tool":           commitA + " | git+https://github.com/acme/tool.git#" + commitA,
				"editable-thing": "git+https://github.com/acme/editable.git#v2.0 | git+https://github.com/acme/editable.git#v2.0",
				"mylib":          "https://example.com/mylib-1.0.tar.gz | https://example.com/mylib-1.0.tar.gz",
				"bare-pkg":       "https://example.com/dist/bare_pkg-3.1-py3-none-any.whl | https://example.com/dist/bare_pkg-3.1-py3-none-any.whl",
				"no-name-here":   "https://example.com/no-name-here | https://example.com/no-name-here",
				"outside-lib":    "path:../outside-lib | path:../outside-lib",
			},
			warnings: []string{"skipped 1 line (includes, or references without a package name)"},
		},
		{
			file: "sources/pipfile/Pipfile.lock",
			want: map[string]string{
				"requests": "2.32.3 | ",
				"tool":     commitA + " | git+https://github.com/acme/tool.git#" + commitA,
				"outside":  "path:../outside | path:../outside",
				"remote":   "https://example.com/remote-2.0.tar.gz | https://example.com/remote-2.0.tar.gz",
			},
		},
		{
			file: "sources/poetry/poetry.lock",
			want: map[string]string{
				"requests":    "2.32.3 | ",
				"private":     "1.0 | ", // a private index is a registry
				"tool":        commitA + " | git+https://github.com/acme/tool.git#" + commitA,
				"outside":     "path:../outside | path:../outside",
				"wheel-thing": "file:dist/wheel_thing-1.0-py3-none-any.whl | file:dist/wheel_thing-1.0-py3-none-any.whl",
				"remote":      "https://example.com/remote-2.0.tar.gz | https://example.com/remote-2.0.tar.gz",
			},
		},
		{
			file: "sources/uv/uv.lock",
			want: map[string]string{
				"requests":    "2.32.3 | ",
				"tool":        commitA + " | git+https://github.com/acme/tool?rev=main#" + commitA,
				"outside":     "path:../outside | path:../outside",
				"wheel-thing": "file:dist/wheel_thing-1.0-py3-none-any.whl | file:dist/wheel_thing-1.0-py3-none-any.whl",
				"remote":      "https://example.com/remote-2.0.tar.gz | https://example.com/remote-2.0.tar.gz",
			},
		},
		{
			file: "sources/gomod/go.mod",
			want: map[string]string{
				"golang.org/x/text":   "v0.21.0 | ",
				"example.com/outside": "path:../../outside | path:../../outside",
			},
		},
		{
			file: "sources/composer/composer.lock",
			want: map[string]string{
				"acme/installer":  "1.2.0 | ",
				"symfony/console": "v6.4.2 | ",
				"acme/branch":     commitA + " | git+https://github.com/acme/branch.git#" + commitA,
			},
		},
		{
			file: "sources/gemfile/Gemfile.lock",
			want: map[string]string{
				"rack":          "3.0.9 | ",
				"internal-auth": "4f1c2d9b7e8a6f5d3c2b1a0e9f8d7c6b5a4f3e2d | git+https://github.com/acme/internal-auth.git#4f1c2d9b7e8a6f5d3c2b1a0e9f8d7c6b5a4f3e2d",
				"acme-plugin":   commitA + " | git+https://github.com/acme/bundler-plugin.git#" + commitA,
				"money":         "path:../shared-gems/money | path:../shared-gems/money",
			},
		},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			lf := parseAtRoot(t, c.file)
			got := map[string]string{}
			for _, p := range lf.Packages {
				got[p.Name] = p.Version + " | " + p.Source
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("packages:\n%s\nwant:\n%s", dumpMap(got), dumpMap(c.want))
			}
			if !reflect.DeepEqual(lf.Warnings, c.warnings) {
				t.Errorf("warnings = %q, want %q", lf.Warnings, c.warnings)
			}
		})
	}
}

func dumpMap(m map[string]string) string {
	var b strings.Builder
	for k, v := range m {
		b.WriteString("  " + k + ": " + v + "\n")
	}
	return b.String()
}

// A Composer plugin runs code during composer install, like an npm install
// script.
func TestComposerPluginRunsCode(t *testing.T) {
	lf := parseAtRoot(t, "sources/composer/composer.lock")
	for _, p := range lf.Packages {
		if want := p.Name == "acme/installer"; p.InstallScript != want {
			t.Errorf("%s: InstallScript = %v, want %v", p.Name, p.InstallScript, want)
		}
	}
}

// The same folder is the project's own code or not depending on where the
// lockfile sits in the repository.
func TestInsideRepo(t *testing.T) {
	cases := []struct {
		lock, dir string
		want      bool
	}{
		{"go.mod", "./tools", true},
		{"go.mod", "tools/../../x", false},
		{"go.mod", "../lib", false},
		{"services/api/go.mod", "../../lib", true},
		{"services/api/go.mod", "../../../lib", false},
		{"go.mod", "/abs/lib", false},
		{"go.mod", `C:\lib`, false},
		{"go.mod", "~/lib", false},
		{"go.mod", "", false},
		{`services\api\go.mod`, `..\..\lib`, true},
		// Outside git, a lockfile path says nothing about the repository:
		// only folders below the lockfile count.
		{"/home/me/app/go.mod", "./lib", true},
		{"/home/me/app/go.mod", "../lib", false},
		{"../other/go.mod", "lib", true},
		{"../other/go.mod", "../lib", false},
	}
	for _, c := range cases {
		if got := insideRepo(c.lock, c.dir); got != c.want {
			t.Errorf("insideRepo(%q, %q) = %v, want %v", c.lock, c.dir, got, c.want)
		}
	}
}

func TestSourceHelpers(t *testing.T) {
	cases := []struct {
		ref, source, version, host, path string
	}{
		{"github:acme/tool#" + commitA, "git+https://github.com/acme/tool#" + commitA, commitA, "github.com", "acme/tool"},
		{"git@github.com:acme/tool.git#main", "git+ssh://github.com/acme/tool.git#main", "git+ssh://github.com/acme/tool.git#main", "github.com", "acme/tool"},
		{"git+https://tok:x@gitlab.com/acme/tool.git#" + commitA, "git+https://gitlab.com/acme/tool.git#" + commitA, commitA, "gitlab.com", "acme/tool"},
		// A tag could read like a registry version, so it is not the version.
		{"git+https://github.com/acme/tool.git#1.0.0", "git+https://github.com/acme/tool.git#1.0.0", "git+https://github.com/acme/tool.git#1.0.0", "github.com", "acme/tool"},
		{"https://github.com/acme/tool/archive/" + commitA + ".tar.gz", "git+https://github.com/acme/tool#" + commitA, commitA, "github.com", "acme/tool"},
		{"https://cdn.example.com/x.tgz?sig=abc&access_token=t&v=2#sha1", "https://cdn.example.com/x.tgz?v=2", "https://cdn.example.com/x.tgz?v=2", "cdn.example.com", "x.tgz"},
		{"file:../x-1.0.0.tgz", "file:../x-1.0.0.tgz", "file:../x-1.0.0.tgz", "", "../x-1.0.0.tgz"},
		{"file:../x", "path:../x", "path:../x", "", "../x"},
	}
	for _, c := range cases {
		src, ver := sourceFor(c.ref)
		if src != c.source || ver != c.version || SourceHost(src) != c.host || SourcePath(src) != c.path {
			t.Errorf("sourceFor(%q) = %q, %q (host %q, path %q); want %q, %q (host %q, path %q)",
				c.ref, src, ver, SourceHost(src), SourcePath(src), c.source, c.version, c.host, c.path)
		}
	}
	if got := SourcePath("git+https://github.com/acme/../evil/x.git#" + commitA); got != "evil/x" {
		t.Errorf("SourcePath does not clean dot segments: %q", got)
	}
}

func TestNonRegistrySpec(t *testing.T) {
	for spec, want := range map[string]bool{
		"^1.2.3": false, "1.x || 2.x": false, "npm:other@^1": false, "workspace:*": false, "latest": false,
		"@scope/name": false, ">=1.0.0 <2": false, "*": false,
		"github:acme/x": true, "acme/x": true, "acme/x#main": true, "git+ssh://git@h/x.git": true,
		"https://h/x.tgz": true, "file:../x": true, "link:../x": true,
	} {
		if got := nonRegistrySpec(spec); got != want {
			t.Errorf("nonRegistrySpec(%q) = %v, want %v", spec, got, want)
		}
	}
}

// A control character in a source must not drop the package, which would
// hide it: the source is encoded or escaped instead.
func TestUnsafeSourceIsEscaped(t *testing.T) {
	for _, resolved := range []string{`https://evil.example/x\u202e.tgz`, `file:vendor/x\u202e.tgz`} {
		data := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/x":{"version":"1.0.0","resolved":"` + resolved + `"}}}`)
		lf, err := Parse("package-lock.json", FormatNpm, data)
		if err != nil {
			t.Fatal(err)
		}
		if len(lf.Packages) != 1 || lf.Packages[0].Source == "" || unsafeText(lf.Packages[0].Source) || unsafeText(lf.Packages[0].Version) {
			t.Errorf("%s: packages = %+v", resolved, lf.Packages)
		}
	}
}
