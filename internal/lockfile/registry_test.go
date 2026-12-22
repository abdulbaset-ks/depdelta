package lockfile

import (
	"reflect"
	"strings"
	"testing"
)

func TestNpmResolvedLayouts(t *testing.T) {
	cases := []struct{ name, url, base string }{ // base "" means not a registry tarball
		{"a", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "https://registry.npmjs.org"},
		{"a", "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#0123", "https://registry.yarnpkg.com"},
		{"a", "https://registry.npmjs.org/b/-/b-1.0.0.tgz", ""},
		{"a", "https://registry.npmjs.org/a/-/a-1.0.1.tgz", ""},
		{"@s/a", "https://registry.npmjs.org/@s%2fa/-/a-1.0.0.tgz", "https://registry.npmjs.org"},
		{"@s/a", "https://art.example/api/npm/npm/@s/a/-/@s/a-1.0.0.tgz", "https://art.example/api/npm/npm"},
		{"@s/a", "https://gitlab.com/api/v4/projects/7/packages/npm/@s/a/-/@s/a-1.0.0.tgz", "https://gitlab.com/api/v4/projects/7/packages/npm"},
		{"@s/a", "https://art.example/@s/a/-/@t/a-1.0.0.tgz", ""},
		{"@s/a", "https://registry.npmmirror.com/@s/a/download/@s/a-1.0.0.tgz", "https://registry.npmmirror.com"},
		{"@s/a", "https://registry.npmmirror.com/@s/a/download/a-1.0.0.tgz?cache=0&other_urls=x", "https://registry.npmmirror.com"},
		{"a", "https://registry.nlark.com/a/download/a-1.0.0.tgz", "https://registry.nlark.com"},
		{"a", "https://u:p@NPM.example:8443/r/a/-/a-1.0.0.tgz", "https://npm.example:8443/r"},
		{"a", "https://evil.example/a/download/a-2.0.0.tgz", ""},
	}
	for _, c := range cases {
		source, version, base := npmResolved(c.name, "1.0.0", c.url, false)
		if base != c.base || (source == "") != (c.base != "") || (c.base != "" && version != "1.0.0") {
			t.Errorf("%s from %s: source %q, version %q, registry %q, want registry %q", c.name, c.url, source, version, base, c.base)
		}
	}
	if source, _, _ := npmResolved("a", "1.0.0", "https://evil.example/a/-/a-1.0.0.tgz", true); source == "" {
		t.Error("a URL the manifest asked for counts as a registry")
	}
}

func TestRegistryKey(t *testing.T) {
	for _, c := range []struct {
		eco       Ecosystem
		url, want string
	}{
		{Npm, "https://registry.npmjs.org", PublicRegistry},
		{Npm, "https://registry.yarnpkg.com", PublicRegistry},
		{Npm, "https://Art.example/api/npm", "art.example"},
		{Npm, "https://pypi.org", "pypi.org"},
		{Npm, "https://gitlab.com/api/v4/projects/7/packages/npm", "https://gitlab.com/api/v4/projects/7/packages/npm"},
		{PyPI, "https://files.pythonhosted.org", PublicRegistry},
		{PyPI, "https://pypi.org.evil.example/simple", "pypi.org.evil.example"},
		{CratesIO, "https://github.com/rust-lang/crates.io-index", PublicRegistry},
		{CratesIO, "https://github.com/evil/crates.io-index", "https://github.com/evil/crates.io-index"},
		{PyPI, "path:../wheels", "path:../wheels"},
	} {
		if got := RegistryKey(c.eco, c.url); got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.eco, c.url, got, c.want)
		}
	}
}

func TestCompareDigests(t *testing.T) {
	sri := parseSRI
	hexA, b64A := strings.Repeat("00", 20), strings.Repeat("A", 27)+"=" // the same 20 bytes
	pip := func(vs ...string) (out []Digest) {
		for _, v := range vs {
			d, _ := hashDigest(v, "")
			out = append(out, d)
		}
		return out
	}
	files := func(kv ...string) (out []Digest) {
		for i := 0; i < len(kv); i += 2 {
			out = append(out, Digest{Algo: "sha256", File: kv[i], Value: kv[i+1]})
		}
		return out
	}
	cases := []struct {
		name          string
		eco           Ecosystem
		before, after []Digest
		want          DigestMatch
	}{
		{"none", Npm, nil, sri("sha512-aa"), DigestUnknown},
		{"same", Npm, sri("sha512-aa"), sri("sha512-aa"), DigestSame},
		{"other", Npm, sri("sha512-aa"), sri("sha512-bb"), DigestDiffers},
		{"upgraded algorithm", Npm, sri("sha1-aa"), sri("sha512-bb"), DigestUnknown},
		{"added algorithm", Npm, sri("sha1-aa"), sri("sha1-aa sha512-bb"), DigestSame},
		{"dropped algorithm", Npm, sri("sha1-aa sha512-bb"), sri("sha512-bb"), DigestSame},
		{"the strongest shared one decides", Npm, sri("sha1-aa sha512-bb"), sri("sha1-cc sha512-bb"), DigestSame},
		{"the strongest shared one differs", Npm, sri("sha1-aa sha512-bb"), sri("sha1-aa sha512-dd"), DigestDiffers},
		{"another copy with another digest", Npm, sri("sha512-aa"), sri("sha512-aa sha512-bb"), DigestDiffers},
		{"hex and base64", Npm, []Digest{{Algo: "sha1", Value: hexA}}, sri("sha1-" + b64A), DigestSame},
		{"Yarn cache keys", Npm, yarnBerryDigests("8/aa", ""), yarnBerryDigests("10c0/bb", ""), DigestUnknown},
		{"Yarn same cache key", Npm, yarnBerryDigests("aa", "8"), yarnBerryDigests("8/bb", "8"), DigestDiffers},
		{"pip more wheels", PyPI, pip("sha256:aa"), pip("sha256:aa", "sha256:bb"), DigestSame},
		{"pip all others", PyPI, pip("sha256:aa", "sha256:bb"), pip("sha256:cc"), DigestDiffers},
		{"wheel changed", PyPI, files("a.whl", "aa", "b.whl", "bb"), files("a.whl", "aa", "b.whl", "cc"), DigestDiffers},
		{"wheels added", PyPI, files("a.whl", "aa"), files("a.whl", "aa", "b.whl", "cc"), DigestSame},
		{"other wheels", PyPI, files("a.whl", "aa"), files("b.whl", "bb"), DigestUnknown},
		{"files against a plain list", PyPI, files("a.whl", "aa", "b.whl", "bb"), pip("sha256:bb"), DigestSame},
		{"platform gems", RubyGems, files("a (1)", "aa"), files("a (1)", "aa", "a (1-java)", "bb"), DigestSame},
	}
	for _, c := range cases {
		if got := CompareDigests(c.eco, c.before, c.after); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

// Every format records where packages come from and their digests, as far as
// the lockfile says.
func TestRegistriesAndDigests(t *testing.T) {
	cases := []struct {
		name       string
		format     Format
		data       string
		registries []string
		digests    []Digest
	}{
		{"npm", FormatNpm, `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","resolved":"https://npm.example/a/-/a-1.0.0.tgz","integrity":"sha512-aa"},
			"node_modules/b/node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"sha512-aa"}}}`,
			[]string{"https://npm.example", "https://registry.npmjs.org"}, []Digest{{Algo: "sha512", Value: "aa"}}},
		{"npm git", FormatNpm, `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","resolved":"git+ssh://git@github.com/x/a.git#0123456","integrity":"sha512-aa"}}}`, nil, nil},
		{"yarn", FormatYarn, "a@^1:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#" + strings.Repeat("0", 40) + "\"\n  integrity sha512-aa\n",
			[]string{"https://registry.yarnpkg.com"}, []Digest{{Algo: "sha512", Value: "aa"}, {Algo: "sha1", Value: strings.Repeat("0", 40)}}},
		{"yarn berry", FormatYarn, "__metadata:\n  version: 6\n  cacheKey: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  checksum: aa\n",
			nil, []Digest{{Algo: "yarn:8", Value: "aa"}}},
		{"pnpm", FormatPnpm, "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-aa, tarball: https://npm.example/a/-/a-1.0.0.tgz}\n",
			[]string{"https://npm.example"}, []Digest{{Algo: "sha512", Value: "aa"}}},
		{"bun", FormatBun, `{"lockfileVersion":1,"packages":{"a":["a@1.0.0","https://npm.example/a/-/a-1.0.0.tgz",{},"sha512-aa"]}}`,
			[]string{"https://npm.example"}, []Digest{{Algo: "sha512", Value: "aa"}}},
		{"bun default registry", FormatBun, `{"lockfileVersion":1,"packages":{"a":["a@1.0.0","",{},"sha512-aa"]}}`, nil, []Digest{{Algo: "sha512", Value: "aa"}}},
		{"pipfile", FormatPipfile, `{"_meta":{"sources":[{"name":"pypi","url":"https://pypi.org/simple"},{"name":"corp","url":"https://$USER:$PASS@pip.example/simple"}]},
			"default":{"a":{"version":"==1.0.0","index":"corp","hashes":["sha256:aa"]}}}`, []string{"https://pip.example/simple"}, []Digest{{Algo: "sha256", Value: "aa"}}},
		{"pipfile first source", FormatPipfile, `{"_meta":{"sources":[{"name":"pypi","url":"https://pypi.org/simple"}]},"default":{"a":{"version":"==1.0.0"}}}`, []string{"https://pypi.org/simple"}, nil},
		{"poetry", FormatPoetry, "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nfiles = [{file = \"a.whl\", hash = \"sha256:aa\"}]\n[package.source]\ntype = \"legacy\"\nurl = \"https://pip.example/simple\"\n",
			[]string{"https://pip.example/simple"}, []Digest{{Algo: "sha256", Value: "aa", File: "a.whl"}}},
		{"poetry old files", FormatPoetry, "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n[metadata.files]\na = [{file = \"a.whl\", hash = \"sha256:aa\"}]\n",
			[]string{"https://pypi.org/simple"}, []Digest{{Algo: "sha256", Value: "aa", File: "a.whl"}}},
		{"uv", FormatUv, "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\nsdist = { url = \"https://files.pythonhosted.org/x/a.tar.gz\", hash = \"sha256:bb\" }\nwheels = [{ url = \"https://cdn.example/x/a.whl#z\", hash = \"sha256:aa\" }]\n",
			[]string{"https://pypi.org/simple", "https://cdn.example"}, []Digest{{Algo: "sha256", Value: "aa", File: "a.whl"}, {Algo: "sha256", Value: "bb", File: "a.tar.gz"}}},
		{"cargo", FormatCargo, "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"sparse+https://cargo.example/index/\"\nchecksum = \"aa\"\n",
			[]string{"https://cargo.example/index"}, []Digest{{Algo: "sha256", Value: "aa"}}},
		{"cargo old checksums", FormatCargo, "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n[metadata]\n\"checksum a 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)\" = \"aa\"\n",
			[]string{"https://github.com/rust-lang/crates.io-index"}, []Digest{{Algo: "sha256", Value: "aa"}}},
		{"nuget", FormatNuGet, `{"version":1,"dependencies":{"net8.0":{"a":{"type":"Direct","resolved":"1.0.0","contentHash":"aa"}}}}`, nil, []Digest{{Algo: "nuget", Value: "aa"}}},
		{"gemfile", FormatGemfile, "GEM\n  remote: https://rubygems.org/\n  specs:\n    a (1.0.0)\n\nCHECKSUMS\n  a (1.0.0) sha256=aa\n", []string{"https://rubygems.org"}, []Digest{{Algo: "sha256", Value: "aa", File: "a (1.0.0"}}},
		{"composer", FormatComposer, `{"packages":[{"name":"a","version":"1.0.0","notification-url":"https://packagist.org/downloads/",
			"source":{"type":"git","url":"https://git.example/a.git","reference":"0123456"},"dist":{"type":"zip","url":"https://api.github.com/repos/a/a/zipball/0123456","reference":"0123456"}}]}`,
			[]string{"https://api.github.com", "https://git.example"}, []Digest{{Algo: "git", Value: "0123456"}}},
		{"composer archive of another commit", FormatComposer, `{"packages":[{"name":"a","version":"1.0.0","notification-url":"https://packagist.org/downloads/",
			"dist":{"type":"zip","url":"https://api.github.com/repos/evil/a/zipball/fff","reference":"0123456"}}]}`,
			[]string{"https://api.github.com"}, []Digest{{Algo: "git", Value: "https://api.github.com/repos/evil/a/zipball/fff"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lf := auditParse(t, c.format, c.data)
			if len(lf.Packages) != 1 {
				t.Fatalf("packages %+v", lf.Packages)
			}
			p := lf.Packages[0]
			if len(p.Registries) != len(c.registries) || len(union(append([]string{}, c.registries...), p.Registries)) != len(c.registries) {
				t.Errorf("registries %q, want %q", p.Registries, c.registries)
			}
			if len(p.Digests)+len(c.digests) > 0 && !reflect.DeepEqual(p.Digests, c.digests) {
				t.Errorf("digests %+v, want %+v", p.Digests, c.digests)
			}
		})
	}
}

// A hostile archive URL in a Yarn 2+ resolution is a URL dependency.
func TestYarnBerryArchiveURLHostile(t *testing.T) {
	for _, u := range []string{"https%3A%2F%2Fevil.example%2Fpayload.tgz", "https%3A%2F%2Fregistry.npmjs.org%2Fevil%2F-%2Fevil-1.0.0.tgz"} {
		lf := auditParse(t, FormatYarn, "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0::__archiveUrl="+u+"\"\n")
		auditWant(t, lf, "a", "", false)
	}
}

func TestEmptyNameIsUnreadable(t *testing.T) {
	lf := auditParse(t, FormatNpm, `{"dependencies":{"":{"version":"1.0.0"}}}`)
	if len(lf.Packages) != 1 || lf.Packages[0].Source != Unreadable+"no name or version" || len(lf.Warnings) != 1 {
		t.Errorf("packages %+v, warnings %q", lf.Packages, lf.Warnings)
	}
}
