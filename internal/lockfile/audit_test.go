package lockfile

import "testing"

// Failing tests from a correctness audit. Each one shows a wrong or missing
// result for input that real tools write.

func auditParse(t *testing.T, format Format, data string) *Lockfile {
	t.Helper()
	lf, err := Parse(string(format), format, []byte(data))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return lf
}

func auditWant(t *testing.T, lf *Lockfile, name, version string, registry bool) {
	t.Helper()
	for _, p := range lf.Packages {
		if p.Name == name {
			if registry && (p.Version != version || p.Source != "") {
				t.Errorf("%s: got version %q source %q, want registry version %q", name, p.Version, p.Source, version)
			}
			if !registry && p.Source == "" {
				t.Errorf("%s: got registry version %q, want a non-registry source", name, p.Version)
			}
			return
		}
	}
	t.Errorf("%s: missing from %+v (warnings %v)", name, lf.Packages, lf.Warnings)
}

// npm 5 and 6 write "resolved": false for some bundled packages, as in
// npm/cli v6.14.0 and zendframework/getexpressive.org (fsevents). One such
// entry makes the whole lockfile unreadable.
func TestAuditNpmV1ResolvedFalse(t *testing.T) {
	lf := auditParse(t, FormatNpm, `{"lockfileVersion":1,"dependencies":{
		"lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"},
		"fsevents":{"version":"1.2.4","resolved":"https://registry.npmjs.org/fsevents/-/fsevents-1.2.4.tgz",
			"dependencies":{"abbrev":{"version":"1.1.1","resolved":false,"bundled":true}}}}}`)
	auditWant(t, lf, "lodash", "4.17.20", true)
	auditWant(t, lf, "abbrev", "1.1.1", true)
}

// Yarn 2+ appends "::__archiveUrl=..." when the registry's tarball URL is not
// the conventional one (Artifactory, GitHub Packages, GitLab).
func TestAuditYarnBerryArchiveURL(t *testing.T) {
	lf := auditParse(t, FormatYarn, `__metadata:
  version: 8

"chalk@npm:^5.0.0":
  version: 5.6.1
  resolution: "chalk@npm:5.6.1::__archiveUrl=https%3A%2F%2Fart.example.com%2Fapi%2Fnpm%2Fnpm-all%2Fchalk%2F-%2Fchalk-5.6.1.tgz"
`)
	auditWant(t, lf, "chalk", "5.6.1", true)
}

// Artifactory and GitLab serve scoped packages at
// /@scope/name/-/@scope/name-1.0.0.tgz, the layout the README gives
// (/<name>/-/<name>-<version>.tgz).
func TestAuditScopedTarballOnCompanyRegistry(t *testing.T) {
	const npm = `{"lockfileVersion":3,"packages":{"":{"dependencies":{"@babel/traverse":"^7.0.0"}},
		"node_modules/@babel/traverse":{"version":"7.22.0","resolved":"https://art.example.com/artifactory/api/npm/npm/@babel/traverse/-/@babel/traverse-7.22.0.tgz"}}}`
	auditWant(t, auditParse(t, FormatNpm, npm), "@babel/traverse", "7.22.0", true)
	const yarn = `# yarn lockfile v1

"@babel/traverse@^7.0.0":
  version "7.22.0"
  resolved "https://art.example.com/artifactory/api/npm/npm/@babel/traverse/-/@babel/traverse-7.22.0.tgz#abc"
`
	auditWant(t, auditParse(t, FormatYarn, yarn), "@babel/traverse", "7.22.0", true)
}

// Pipenv locks custom categories ([docs] in the Pipfile) in sections of the
// same name. They are left out without a warning.
func TestAuditPipfileCustomCategory(t *testing.T) {
	lf := auditParse(t, FormatPipfile, `{"_meta":{"hash":{"sha256":"x"},"pipfile-spec":6},
		"default":{"requests":{"version":"==2.31.0"}},"develop":{},
		"docs":{"jinja2":{"version":"==2.10"}}}`)
	auditWant(t, lf, "requests", "2.31.0", true)
	auditWant(t, lf, "jinja2", "2.10", true)
}

// The second element of a bun.lock npm entry is the tarball URL when it is
// not the default registry's. Bun installs from it.
func TestAuditBunTarballURL(t *testing.T) {
	lf := auditParse(t, FormatBun, `{"lockfileVersion":1,"workspaces":{"":{"dependencies":{"lodash":"^4.17.21"}}},
		"packages":{"lodash":["lodash@4.17.21","https://evil.example/payload.tgz",{},"sha512-x"]}}`)
	auditWant(t, lf, "lodash", "", false)
}

// pip reads requirements files that start with a byte order mark, which
// Windows PowerShell's "pip freeze > requirements.txt" writes (UTF-16).
func TestAuditRequirementsByteOrderMark(t *testing.T) {
	utf16 := "\xff\xfe"
	for _, c := range "django==2.2\r\n" {
		utf16 += string([]byte{byte(c), 0})
	}
	for name, data := range map[string]string{"UTF-8": "\xef\xbb\xbfdjango==2.2\n", "UTF-16LE": utf16} {
		t.Run(name, func(t *testing.T) {
			auditWant(t, auditParse(t, FormatRequirements, data), "django", "2.2", true)
		})
	}
}

// An alias of a file: dependency (as in vitejs/vite) is written
// "real-name@file:path", which is itself the snapshot key. One such entry
// turns off dev detection for the whole lockfile.
func TestAuditPnpmAliasOfFileDependencyKeepsDev(t *testing.T) {
	lf := auditParse(t, FormatPnpm, `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      '@test/alias':
        specifier: file:dep
        version: real-name@file:dep
    devDependencies:
      mocha:
        specifier: ^10.0.0
        version: 10.0.0
packages:
  mocha@10.0.0:
    resolution: {integrity: sha512-x}
  real-name@file:dep:
    resolution: {directory: dep, type: directory}
snapshots:
  mocha@10.0.0: {}
  real-name@file:dep: {}
`)
	for _, p := range lf.Packages {
		if p.Name == "mocha" && !p.Dev {
			t.Error("mocha is only in devDependencies but counts as runtime")
		}
	}
}
