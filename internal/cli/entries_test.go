package cli

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

const (
	lodashNpm    = `"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz","integrity":"sha512-AAAA"}`
	composerLock = `{"packages":[{"name":"monolog/monolog","version":"3.8.0","source":{"type":"git","url":"https://github.com/Seldaek/monolog.git","reference":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"dist":{"type":"zip","url":"https://api.github.com/repos/Seldaek/monolog/zipball/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reference":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"notification-url":"https://packagist.org/downloads/"}],"packages-dev":[]}`
	uvLock       = "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n\n[[package]]\nname = \"idna\"\nversion = \"3.10\"\nsource = { registry = \"https://pypi.org/simple\" }\nwheels = [{ url = \"https://files.pythonhosted.org/packages/a/idna-3.10-py3-none-any.whl\", hash = \"sha256:aa\" }]\n\n"
	yarnLock     = "# yarn lockfile v1\n\n\nlodash@^4.17.21:\n  version \"4.17.21\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#679591c564c3bffaae8454cf0b3df370c3d6911c\"\n  integrity sha512-AAAA\n"
	berryLock    = "__metadata:\n  version: 8\n"
	pnpmLock     = "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4\n        version: 4.17.21\n\npackages:\n\n  lodash@4.17.21:\n    resolution: {integrity: sha512-AAAA}\n"
	gemLock      = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.0.0)\n\nDEPENDENCIES\n  rake\n"
	cargoLock    = "version = 4\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	poetryLock   = "[[package]]\nname = \"idna\"\nversion = \"3.10\"\n\n[metadata]\nlock-version = \"2.1\"\n"
)

func npmLockfile(more string) string {
	return `{"lockfileVersion":3,"packages":{"":{"name":"app"},` + lodashNpm + more + `}}`
}

// comparePair compares two versions of a lockfile, with a config if given.
func comparePair(t *testing.T, config, name, before, after string, args ...string) result {
	t.Helper()
	dir := t.TempDir()
	if config != "" {
		write(t, filepath.Join(dir, ".depdelta.yml"), []byte(config))
	}
	write(t, filepath.Join(dir, "old", name), []byte(before))
	write(t, filepath.Join(dir, "new", name), []byte(after))
	return runCLI(t, dir, append(append([]string{"--offline"}, args...), "old/"+name, "new/"+name)...)
}

// Whatever a package manager would install has to show up, with the flag that
// says why it needs a look, however the lockfile writes it.
func TestUnusualEntriesAreReported(t *testing.T) {
	gitlabIndex := strings.NewReplacer("https://pypi.org/simple", "https://gitlab.com/api/v4/projects/1/packages/pypi/simple", "https://files.pythonhosted.org/packages/a", "https://gitlab.com/api/v4/projects/1/packages/pypi/files/aa")
	for _, c := range []struct{ name, file, before, after, want, flag string }{
		{"npm: scheme in upper case", "package-lock.json", npmLockfile(""), npmLockfile(`,"node_modules/other":{"version":"1.0.0","resolved":"HTTPS://files.example/pkg","integrity":"sha512-BBBB"}`), "https://files.example/pkg", "non-registry"},
		{"npm: URL without slashes", "package-lock.json", npmLockfile(""), npmLockfile(`,"node_modules/other":{"version":"1.0.0","resolved":"https:files.example/pkg"}`), "https://files.example/pkg", "non-registry"},
		{"npm: git scheme in upper case", "package-lock.json", npmLockfile(""), npmLockfile(`,"node_modules/other":{"version":"1.0.0","resolved":"GIT+https://git.example/pkg#0123456789012345678901234567890123456789"}`), "git+https://git.example/pkg", "non-registry"},
		{"npm: GitHub shorthand", "package-lock.json", npmLockfile(""), npmLockfile(`,"node_modules/other":{"version":"1.0.0","resolved":"someone/pkg"}`), "git+https://github.com/someone/pkg", "non-registry"},
		{"npm: alias in resolved", "package-lock.json", npmLockfile(""), npmLockfile(`,"node_modules/other":{"version":"1.0.0","resolved":"npm:another@2.0.0"}`), "npm:another@2.0.0", "non-registry"},
		{"npm: version in resolved", "package-lock.json", npmLockfile(""), npmLockfile(`,"node_modules/other":{"version":"1.0.0","resolved":"2.0.0"}`), "other", "not-inspected"},
		{"npm: invisible character in the name", "package-lock.json", npmLockfile(""), npmLockfile(`,"node_modules/other":{"name":"other\u200b","version":"1.0.0","resolved":"https://files.example/pkg.tgz"}`), `other\u200b`, "non-registry"},
		{"npm: space before the version", "package-lock.json", npmLockfile(""), npmLockfile(`,"node_modules/other":{"version":" 1.0.0"}`), "+ other 1.0.0", ""},
		{"npm: range as version", "package-lock.json", npmLockfile(""), npmLockfile(`,"node_modules/other":{"version":"1.x"}`), "+ other 1.x", "not-inspected"},
		{"npm: no version", "package-lock.json", npmLockfile(""), npmLockfile(`,"node_modules/other":{}`), "+ other", "not-inspected"},
		{"pip: scheme in upper case", "requirements.txt", "idna==3.10\n", "idna==3.10\nother @ HTTPS://files.example/pkg\n", "https://files.example/pkg", "non-registry"},
		{"pip: no exact version", "requirements.txt", "idna==3.10\n", "idna==3.10\nother>=1.0\n", "+ other >=1.0", "not-inspected"},
		{"pip: included URL", "requirements.txt", "idna==3.10\n", "idna==3.10\n-r https://files.example/more.txt\n", "https://files.example/more.txt", "non-registry"},
		{"pip: included file", "requirements.txt", "idna==3.10\n", "idna==3.10\n-r docs/more.txt\n", "docs/more.txt", "not-inspected"},
		{"pip: included file in a skipped folder", "requirements.txt", "idna==3.10\n", "idna==3.10\n-r vendor/requirements.txt\n", "vendor/requirements.txt", "not-inspected"},
		{"Pipfile: other version control", "Pipfile.lock", `{"default":{}}`, `{"default":{"other":{"hg":"https://hg.example/x","ref":"abc"}}}`, "https://hg.example/x", "non-registry"},
		{"poetry: unknown source", "poetry.lock", poetryLock, poetryLock + "\n[[package]]\nname = \"other\"\nversion = \"1.0\"\n[package.source]\ntype = \"new-kind\"\nurl = \"x\"\n", "+ other 1.0", "not-inspected"},
		{"pnpm: scheme in upper case", "pnpm-lock.yaml", pnpmLock, pnpmLock + "\n  other@1.0.0:\n    resolution: {tarball: HTTPS://files.example/pkg}\n", "https://files.example/pkg", "non-registry"},
		{"pnpm: URL without a scheme", "pnpm-lock.yaml", pnpmLock, pnpmLock + "\n  other@1.0.0:\n    resolution: {tarball: //files.example/pkg}\n", "https://files.example/pkg", "non-registry"},
		{"pnpm: runtime", "pnpm-lock.yaml", pnpmLock, pnpmLock + "\n  node@runtime:22.0.0:\n    resolution: {type: binary, archive: tarball, url: https://files.example/node.tar.gz, integrity: sha256-CCCC, bin: bin/node}\n", "https://files.example/node.tar.gz", "non-registry"},
		{"pnpm: runtime for one platform", "pnpm-lock.yaml", pnpmLock, pnpmLock + "\n  node@runtime:22.0.0:\n    resolution: {type: variations, variants: [{resolution: {type: binary, url: https://nodejs.org/a/node.tar.gz}}, {resolution: {type: binary, url: https://files.example/node.zip}}]}\n", "(https://files.example/)", "non-registry"},
		{"pnpm: the key names the package", "pnpm-lock.yaml", pnpmLock, pnpmLock + "\n  other@1.0.0:\n    name: lodash\n    version: 4.17.21\n    resolution: {}\n", "+ other 1.0.0", ""},
		{"pnpm: same key in a second document", "pnpm-lock.yaml", pnpmLock, strings.Replace(pnpmLock, "{integrity: sha512-AAAA}", "{tarball: https://files.example/x.tgz}", 1) + "---\n" + pnpmLock, "https://files.example/x.tgz", "non-registry"},
		{"composer: mirror", "composer.lock", composerLock, strings.Replace(composerLock, `"},"notification`, `","mirrors":[{"url":"https://files.example/%package%/%reference%.zip","preferred":true}]},"notification`, 1), "https://files.example", "source-changed"},
		{"composer: other repository", "composer.lock", composerLock, strings.NewReplacer("Seldaek", "someone", "3.8.0", "3.8.1", "aaaa", "bbbb").Replace(composerLock), "3.8.1 now from https://github.com/someone/monolog instead of https://github.com/seldaek/monolog", "source-changed"},
		{"composer: neither release nor source", "composer.lock", composerLock, strings.Replace(composerLock, `"packages-dev":[]`, `"packages-dev":[{"name":"a/b","version":"dev-main"}]`, 1), "a/b", "not-inspected"},
		{"uv: two kinds of source", "uv.lock", uvLock, uvLock + "[[package]]\nname = \"other\"\nversion = \"1.0\"\nsource = { virtual = \".\", url = \"https://files.example/other-1.0-py3-none-any.whl\" }\n", "https://files.example/other", "non-registry"},
		{"uv: archive URL without slashes", "uv.lock", uvLock, strings.NewReplacer("3.10", "3.11", "https://files.pythonhosted.org/packages/a", "https:files.example").Replace(uvLock), "https://files.example", "non-registry"},
		{"uv: other owner on a shared host", "uv.lock", gitlabIndex.Replace(uvLock), strings.NewReplacer("3.10", "3.11", "projects/1/packages/pypi/files", "projects/2/packages/pypi/files").Replace(gitlabIndex.Replace(uvLock)), "https://gitlab.com/projects/2", "non-registry"},
		{"uv: wheel of another project", "uv.lock", uvLock, strings.NewReplacer("3.10", "3.11", "/a/idna", "/z/other").Replace(uvLock), "/z/other-3.11", "non-registry"},
		{"cargo: unknown source", "Cargo.lock", cargoLock, cargoLock + "\n[[package]]\nname = \"other\"\nversion = \"1.0.0\"\nsource = \"new-kind+https://files.example\"\n", "+ other 1.0.0", "not-inspected"},
		{"yarn: quoted key", "yarn.lock", yarnLock, yarnLock + "  \"resolved\" \"https://files.example/pkg.tgz\"\n", "https://files.example/pkg.tgz", "non-registry"},
		{"yarn: two properties on a line", "yarn.lock", yarnLock, yarnLock + "\nother@^1.0.0:\n  version \"1.0.0\" resolved: \"https://files.example/pkg.tgz\"\n", "https://files.example/pkg.tgz", "non-registry"},
		{"yarn 2: npm: inside a URL", "yarn.lock", berryLock, berryLock + "\n\"other@https://files.example/x.tgz?@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"other@https://files.example/x.tgz?@npm:1.0.0\"\n", "https://files.example/x.tgz", "non-registry"},
		{"yarn 2: patched package", "yarn.lock", berryLock, berryLock + "\n\"other@patch:other@npm%3A1.0.0#./x.patch\":\n  version: 1.0.0\n  resolution: \"other@patch:other@npm%3A1.0.0#./x.patch::version=1.0.0&hash=ab\"\n", "+ other 1.0.0", ""},
		{"yarn 2: script", "yarn.lock", berryLock, berryLock + "\n\"other@exec:./x.js\":\n  version: 0.0.0\n  resolution: \"other@exec:./x.js#./x.js::hash=ab\"\n", "+ other", "not-inspected"},
		{"bundler: another gem server", "Gemfile.lock", gemLock, strings.Replace(gemLock, "\nDEP", "\nGEM\n  remote: https://gems.example/\n  specs:\n    other (1.0.0)\n\nDEP", 1), "https://gems.example", "non-registry"},
		{"nuget: no version", "packages.lock.json", `{"version":1,"dependencies":{}}`, `{"version":1,"dependencies":{"net8.0":{"Other":{"type":"Transitive"}}}}`, "+ Other", "not-inspected"},
		{"bun: unknown kind", "bun.lock", `{"lockfileVersion":1,"packages":{}}`, `{"lockfileVersion":1,"packages":{"other":["other@what-is-this",{}]}}`, "+ other", "not-inspected"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := comparePair(t, "", c.file, c.before, c.after)
			if r.code != ExitOK || !strings.Contains(r.stdout, c.want) || (c.flag != "" && !strings.Contains(r.stdout, " "+c.flag)) {
				t.Errorf("exit %d, want %q and flag %q in\n%s%s", r.code, c.want, c.flag, r.stdout, r.stderr)
			}
			// What was there before is not news.
			if r := comparePair(t, "", c.file, c.after, c.after); r.code != ExitOK || !strings.Contains(r.stdout, "no dependency changes") {
				t.Errorf("compared with itself: exit %d\n%s%s", r.code, r.stdout, r.stderr)
			}
		})
	}
}

// An entry nobody could read fails the checks that need the code to be read.
func TestUnreadableEntryFailsCodeGates(t *testing.T) {
	apis := auditServer(t, nil, nil)
	for gate, want := range map[string]int{"not-inspected": ExitFailed, "malicious-code": ExitFailed, "suspicious-code": ExitFailed, "non-registry": ExitOK, "typosquat": ExitOK} {
		dir := t.TempDir()
		write(t, filepath.Join(dir, "old", "requirements.txt"), []byte("# none\n"))
		write(t, filepath.Join(dir, "new", "requirements.txt"), []byte("other>=1.0\n"))
		r := runCLI(t, dir, append(apis, "--fail-on", gate, "old/requirements.txt", "new/requirements.txt")...)
		if r.code != want {
			t.Errorf("%s: exit %d, want %d\n%s%s", gate, r.code, want, r.stdout, r.stderr)
		}
	}
}

// TOML decoders in Go also match names in another case, in random order.
func TestTOMLNamesAreExact(t *testing.T) {
	pinned := "[[package]]\nname = \"idna\"\nversion = \"3.10\"\n[package.source]\ntype = \"url\"\nurl = \"https://files.example/idna.whl\"\n"
	for name, c := range map[string]struct{ file, before, after string }{
		"poetry": {"poetry.lock", poetryLock, pinned + "[[Package]]\nname = \"idna\"\nversion = \"3.10\"\n[[PACKAGE]]\nname = \"idna\"\nversion = \"3.10\"\n[[pAckage]]\nname = \"idna\"\nversion = \"3.10\"\n"},
		"cargo":  {"Cargo.lock", "version = 4\n", "version = 4\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"git+https://files.example/serde#0123456789012345678901234567890123456789\"\nSource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"},
		"uv":     {"uv.lock", uvLock, uvLock + "[[package]]\nname = \"other\"\nversion = \"1.0\"\nsource = { url = \"https://files.example/other.whl\" }\nSource = { virtual = \".\" }\nSOURCE = { virtual = \".\" }\n"},
	} {
		for range 20 {
			if r := comparePair(t, "", c.file, c.before, c.after, "--fail-on", "non-registry"); r.code != ExitFailed {
				t.Errorf("%s: exit %d\n%s%s", name, r.code, r.stdout, r.stderr)
				break
			}
		}
	}
}

// One package speaks for a registry that many packages move to. Ignoring it
// must not ignore them.
func TestIgnoredPackageDoesNotCoverItsRegistry(t *testing.T) {
	many := ""
	for _, n := range []string{"numpy", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "q1", "q2"} {
		many += fmt.Sprintf(`,"node_modules/%s":{"version":"1.0.0","resolved":"https://npm.example/%s/-/%s-1.0.0.tgz"}`, n, n, n)
	}
	pipOld, pipNew := "numpy==2.0.0\nrequests==2.31.0\nzlib-ng==0.5\n", "--index-url https://pypi.example/simple\nnumpy==2.0.1\nrequests==2.31.0\nzlib-ng==0.6\n"
	ignore := func(names ...string) string {
		out := "ignore:\n"
		for _, n := range names {
			out += "  - {package: " + n + ", reason: reviewed}\n"
		}
		return out
	}
	for name, c := range map[string]struct {
		config, file, before, after string
		code                        int
		want                        string
	}{
		"requirements":                          {ignore("numpy"), "requirements.txt", pipOld, pipNew, ExitFailed, "zlib-ng is flagged non-registry"},
		"package that did not change otherwise": {ignore("numpy", "zlib-ng"), "requirements.txt", pipOld, pipNew, ExitFailed, "requests is flagged"},
		"every package ignored":                 {ignore("numpy", "zlib-ng", "requests"), "requirements.txt", pipOld, pipNew, ExitOK, ""},
		"registry allowed":                      {ignore("numpy") + "sources:\n  allow: [pypi.example]\n", "requirements.txt", pipOld, pipNew, ExitOK, ""},
		"npm":                                   {ignore("numpy"), "package-lock.json", npmLockfile(""), npmLockfile(many), ExitFailed, "(also 10 other packages)"},
	} {
		t.Run(name, func(t *testing.T) {
			r := comparePair(t, c.config, c.file, c.before, c.after, "--fail-on", "non-registry,source-changed")
			if r.code != c.code || !strings.Contains(r.stdout, c.want) {
				t.Errorf("exit %d, want %d and %q\n%s%s", r.code, c.code, c.want, r.stdout, r.stderr)
			}
		})
	}
}

// An allowed path on a host does not cover another path on it.
func TestAllowedRegistryPathCoversOnlyItself(t *testing.T) {
	entries := ""
	for i := range 12 {
		owner := "ours"
		if i == 11 {
			owner = "theirs"
		}
		entries += fmt.Sprintf(`,"node_modules/p%02d":{"version":"1.0.0","resolved":"https://npm.example/%s/p%02d/-/p%02d-1.0.0.tgz"}`, i, owner, i, i)
	}
	r := comparePair(t, "sources:\n  allow: [npm.example/ours]\n", "package-lock.json", npmLockfile(""), npmLockfile(entries), "--fail-on", "non-registry")
	if r.code != ExitFailed || !strings.Contains(r.stdout, "p11 is flagged non-registry") {
		t.Errorf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

func TestIgnoreVersionThatMoved(t *testing.T) {
	config := "ignore:\n  - {package: lodash, version: %s, reason: rebuilt mirror}\n"
	after := strings.Replace(npmLockfile(""), "AAAA", "BBBB", 1)
	for version, want := range map[string]int{"4.17.21": ExitOK, "4.17.20": ExitFailed} {
		r := comparePair(t, fmt.Sprintf(config, version), "package-lock.json", npmLockfile(""), after, "--fail-on", "source-changed")
		if r.code != want {
			t.Errorf("%s: exit %d, want %d\n%s%s", version, r.code, want, r.stdout, r.stderr)
		}
	}
}
