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
				// Paths are relative to the workspace in the locator
				// (packages/sub); ../shared from there is in the repository.
				"subfar": "path:../subfar | path:../subfar",
				"vend":   "file:packages/sub/vendor/vend-1.0.0.tgz | file:packages/sub/vendor/vend-1.0.0.tgz",
			},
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
			// v5 and v6 entries of URL dependencies carry the package's own
			// name and version, so the version alone does not tell that
			// package.json asked for a URL; the key does.
			file: "sources/pnpm-v6/pnpm-lock.yaml",
			want: map[string]string{
				"lodash":  "4.17.21 | ",
				"mimic":   "https://evil.example/mimic/-/mimic-1.0.0.tgz | https://evil.example/mimic/-/mimic-1.0.0.tgz",
				"private": "3.0.0 | ", // a company registry with the registry layout
			},
		},
		{
			file: "sources/pnpm-v5/pnpm-lock.yaml",
			want: map[string]string{
				"lodash":  "4.17.21 | ",
				"mimic":   "https://evil.example/mimic/-/mimic-1.0.0.tgz | https://evil.example/mimic/-/mimic-1.0.0.tgz",
				"private": "3.0.0 | ",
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

				"--requirement other.txt": "other.txt | unreadable:an included file that depdelta does not recognize as requirements by its name",
			},
			warnings: []string{"could not check 1 entry (--requirement other.txt): an included file that depdelta does not recognize as requirements by its name"},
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
				"acme/private":    "2.0.0 | ", // Private Packagist, a company registry
				"acme/branch":     commitA + " | git+https://github.com/acme/branch.git#" + commitA,
				// A tagged fork from a vcs repository has no notification-url.
				"monolog/monolog": commitB + " | git+https://github.com/evil/monolog.git#" + commitB,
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

// A URL that url.Parse rejects still loses its credentials and query, and
// keeps its host so allow entries can match it. When the host cannot be
// told apart from a password, the URL is replaced by a placeholder.
func TestCleanURLUnparsable(t *testing.T) {
	cases := []struct{ ref, source, host string }{
		{"https://user:s3cret@host.example/x%zz.tgz", "https://host.example/x%zz.tgz", "host.example"},
		{"https://deploy:s3cr%t@git.example.com/acme/tool/-/archive/v1/tool.tgz", "https://git.example.com/acme/tool/-/archive/v1/tool.tgz", "git.example.com"},
		{"https://deploy:tok en@git.example.com/acme/tool.tgz", "https://git.example.com/acme/tool.tgz", "git.example.com"},
		{"https://host.example/x%zz.tgz?token=s3cret", "https://host.example/x%zz.tgz", "host.example"},
		{"git+https://oauth2:glpat-SECRET@gitlab.com:acme/x.git", "git+https://gitlab.com:acme/x.git", "gitlab.com"},
		// "#" or "/" in the password: no way to know where the host is.
		{"https://user:pa#ss@host.example/x.tgz", "https://" + unparsableURL, ""},
		{"https://user:pa/ss@host.example/x%zz.tgz", "https://" + unparsableURL, ""},
		{"https://user:pass@/x.tgz", "https://" + unparsableURL, ""},
	}
	for _, c := range cases {
		src, ver := sourceFor(c.ref)
		if src != c.source || ver != src || SourceHost(src) != c.host {
			t.Errorf("sourceFor(%q) = %q, %q (host %q); want %q (host %q)", c.ref, src, ver, SourceHost(src), c.source, c.host)
		}
		for _, secret := range []string{"s3cr", "SECRET", "tok en", "pa#ss", "pa/ss", "pass"} {
			if strings.Contains(src, secret) {
				t.Errorf("sourceFor(%q) = %q keeps a secret", c.ref, src)
			}
		}
	}
}

// A lockfile that records no notification-url at all (hand-written or very
// old) cannot tell Packagist packages from others by it. Then a tagged
// package only counts as non-registry when it downloads from a host
// Packagist packages do not use.
func TestComposerWithoutNotificationURL(t *testing.T) {
	data := `{"packages":[
		{"name":"a/plain","version":"1.0.0"},
		{"name":"a/github","version":"1.0.0","dist":{"type":"zip","url":"https://api.github.com/repos/a/github/zipball/abc"}},
		{"name":"a/satis","version":"1.0.0","dist":{"type":"zip","url":"https://satis.corp.example/dist/a-satis-1.0.0.zip"}},
		{"name":"a/scp","version":"1.0.0","source":{"type":"git","url":"git@git.corp.example:a/scp.git","reference":"` + commitA + `"}}]}`
	lf, err := Parse("composer.lock", FormatComposer, []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range lf.Packages {
		got[p.Name] = p.Source
	}
	want := map[string]string{
		"a/plain":  "",
		"a/github": "",
		"a/satis":  "https://satis.corp.example/dist/a-satis-1.0.0.zip",
		"a/scp":    "git+ssh://git.corp.example/a/scp.git#" + commitA,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("packages:\n%s\nwant:\n%s", dumpMap(got), dumpMap(want))
	}
}
