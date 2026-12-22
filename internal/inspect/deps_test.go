package inspect

import (
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

func findingFor(fs []Finding, rule Rule, text string) bool {
	for _, f := range fs {
		if f.Rule == rule && strings.Contains(f.Snippet, text) {
			return true
		}
	}
	return false
}

// axiosLike builds an npm package whose code writes its own version into a
// constant, like axios's lib/env/data.js.
func axiosLike(version, deps, extra string) []File {
	return files(
		"package.json", `{"name":"x","version":"`+version+`","dependencies":{"follow-redirects":"^1"`+deps+`}}`,
		"lib/env/data.js", `export const VERSION = "`+version+`";`+"\n",
		"lib/x.js", "import fr from 'follow-redirects';\nexport default fr;\n"+extra,
	)
}

func TestUnusedDependencyInUnchangedRelease(t *testing.T) {
	// The 2026 axios hijack: the manifest gained plain-crypto-js, nothing
	// imports it, and no code changed except the version constant.
	old := Scan(axiosLike("1.14.0", "", ""))
	new := Scan(axiosLike("1.14.1", `,"plain-crypto-js":"^4.2.1"`, ""))
	v := Compare(old, new)
	if v.Level != Malicious || len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], "changes no code: plain-crypto-js") {
		t.Fatalf("level %v, reasons %v", v.Level, v.Reasons)
	}
	if !findingFor(v.Findings, RuleUnusedDep, "plain-crypto-js: added in this release") {
		t.Errorf("no evidence naming the dependency: %+v", v.Findings)
	}
	// The patch-release rule does not list the same dependency again.
	for _, r := range v.Reasons {
		if strings.Contains(r, "a patch release adds") {
			t.Errorf("reported twice: %v", v.Reasons)
		}
	}
}

func TestUnusedDependencyWithCodeChanges(t *testing.T) {
	old := Scan(axiosLike("1.14.0", "", ""))
	new := Scan(axiosLike("2.0.0", `,"zzq-helper":"^1"`, "export const more = 1;\n"))
	v := Compare(old, new)
	if v.Level != Suspicious || len(v.Reasons) != 1 || v.Reasons[0] != "adds a dependency that nothing in the package uses: zzq-helper" {
		t.Fatalf("level %v, reasons %v", v.Level, v.Reasons)
	}
	// A name that imitates a popular package makes it malicious.
	new = Scan(axiosLike("2.0.0", `,"lodahs":"^1"`, "export const more = 1;\n"))
	if v := Compare(old, new); v.Level != Malicious || !strings.Contains(strings.Join(v.Reasons, " "), "lodahs (imitates lodash)") {
		t.Fatalf("lookalike: level %v, reasons %v", v.Level, v.Reasons)
	}
	// Unless code loads modules by a computed name: then the dependency may
	// be in use, and it stays a question for a human.
	new = Scan(axiosLike("2.0.0", `,"lodahs":"^1"`, "export const load = (n) => require(n);\n"))
	v = Compare(old, new)
	if v.Level != Suspicious || !findingFor(v.Findings, RuleUnusedDep, "loads modules by computed name") {
		t.Fatalf("dynamic require: level %v, reasons %v, findings %+v", v.Level, v.Reasons, v.Findings)
	}
}

func TestUsedDependencies(t *testing.T) {
	old := `{"name":"x","version":"1.0.0","dependencies":{}}`
	newManifest := func(dep string, more string) string {
		return `{"name":"x","version":"1.1.0","dependencies":{"` + dep + `":"^1"}` + more + `}`
	}
	cases := []struct {
		name, dep, more string
		files           []string
	}{
		{"require", "zzq-a", "", []string{"index.js", "const a = require('zzq-a');\n"}},
		{"require subpath", "zzq-a", "", []string{"index.js", `const a = require("zzq-a/lib/x");` + "\n"}},
		{"import from", "zzq-a", "", []string{"index.mjs", "import a from 'zzq-a';\n"}},
		{"dynamic import of a literal", "zzq-a", "", []string{"index.mjs", "const a = await import('zzq-a');\n"}},
		{"export from", "zzq-a", "", []string{"index.mjs", "export * from \"zzq-a\";\n"}},
		{"require.resolve", "zzq-a", "", []string{"index.js", "const p = require.resolve('zzq-a/package.json');\n"}},
		{"scoped", "@zzq/a", "", []string{"index.ts", "import { a } from '@zzq/a/sub';\n"}},
		{"bin script without extension", "zzq-a", `,"bin":{"x":"bin/x"}`, []string{"index.js", "module.exports = 1;\n", "bin/x", "#!/usr/bin/env node\nrequire('zzq-a')();\n"}},
		{"stylesheet", "zzq-a", "", []string{"index.js", "module.exports = 1;\n", "style.scss", "@import '~zzq-a/scss/base';\n"}},
		{"install script runs its command", "zzq-a", `,"scripts":{"install":"zzq-a || node-gyp rebuild"}`, []string{"index.js", "module.exports = 1;\n"}},
		{"tool setting in package.json", "@zzq/prettier-cfg", `,"prettier":"@zzq/prettier-cfg"`, []string{"index.js", "module.exports = 1;\n"}},
		{"after an apostrophe in a comment", "zzq-a", "", []string{"index.js", "// don't break\nconst a = require('zzq-a');\n"}},
		{"type declarations", "@types/zzq", "", []string{"index.js", "module.exports = 1;\n"}},
		{"plugin loaded by short name", "eslint-plugin-zzq", "", []string{"index.js", "module.exports = { plugins: ['zzq'] };\n"}},
		{"preset", "@zzq/babel-preset-x", "", []string{"index.js", "module.exports = 1;\n"}},
		{"also a peer dependency", "zzq-host", `,"peerDependencies":{"zzq-host":"*"}`, []string{"index.js", "module.exports = 1;\n"}},
		{"well-known package", "lodash", "", []string{"index.js", "module.exports = 1;\n"}},
	}
	for _, c := range cases {
		oldFiles := files(append([]string{"package.json", old}, c.files...)...)
		newFiles := files(append([]string{"package.json", newManifest(c.dep, c.more)}, c.files...)...)
		if v := Compare(Scan(oldFiles), Scan(newFiles)); v.Level != Clean {
			t.Errorf("%s: level %v, reasons %v", c.name, v.Level, v.Reasons)
		}
	}
}

func TestUnusedDependencyOnlyForUpgrades(t *testing.T) {
	// A new package's dependencies are judged by other checks; an empty
	// metadata package has no code to search.
	fs := Scan(files("package.json", `{"name":"x","version":"1.0.0","dependencies":{"zzq-a":"^1"}}`, "index.js", "module.exports = 1;\n"))
	if v := Assess(fs); v.Level != Clean {
		t.Errorf("new package: level %v, reasons %v", v.Level, v.Reasons)
	}
	if !findingFor(fs, RuleUnusedDep, "zzq-a") {
		t.Error("unused dependency not recorded")
	}
	meta := Scan(files("package.json", `{"name":"x","version":"1.0.0","dependencies":{"zzq-a":"^1"}}`, "README.md", "zzq"))
	if findingFor(meta, RuleUnusedDep, "zzq-a") {
		t.Error("package without code: unused dependency recorded")
	}
}

func TestUnusedPythonDependency(t *testing.T) {
	pkg := func(version, requires, code string) []File {
		return files(
			"PKG-INFO", "Metadata-Version: 2.1\nName: x\nVersion: "+version+"\n"+requires,
			"x/__init__.py", "import yaml\n"+code,
		)
	}
	old := Scan(pkg("1.0.0", "Requires-Dist: PyYAML\n", ""))
	// A Python miss is weaker evidence: suspicious, even with no code change.
	v := Compare(old, Scan(pkg("1.0.1", "Requires-Dist: PyYAML\nRequires-Dist: zzq-helper\n", "")))
	if v.Level != Suspicious || !findingFor(v.Findings, RuleUnusedDep, "zzq-helper") {
		t.Fatalf("level %v, reasons %v", v.Level, v.Reasons)
	}
	// Import names that differ from the distribution name.
	for name, c := range map[string][2]string{
		"python- prefix":    {"python-zzqlib", "import zzqlib\n"},
		"py prefix":         {"PyZzqlib", "from zzqlib import a\n"},
		"dashes":            {"zzq-tools", "from zzq_tools.sub import a\n"},
		"namespace package": {"zzq-cloud-storage", "from zzq.cloud import storage\n"},
		"import_module":     {"zzq-a", "importlib.import_module('zzq_a')\n"},
		"optional extra":    {"zzq-b; extra == \"x\"", ""},
		"stubs":             {"types-zzq", ""},
	} {
		v := Compare(old, Scan(pkg("1.1.0", "Requires-Dist: PyYAML\nRequires-Dist: "+c[0]+"\n", c[1])))
		if v.Level != Clean {
			t.Errorf("%s: level %v, reasons %v", name, v.Level, v.Reasons)
		}
	}
}

func TestUnusedCrate(t *testing.T) {
	krate := func(version, deps, lib, build string) []File {
		return files(
			"Cargo.toml", "[package]\nname = \"x\"\nversion = \""+version+"\"\n\n[dependencies.zzq-core]\nversion = \"1\"\n"+deps,
			"src/lib.rs", "use zzq_core::Thing;\n"+lib,
			"build.rs", "fn main() {\n"+build+"}\n",
		)
	}
	old := Scan(krate("0.3.6", "", "", ""))
	// The arrayref hijack: a lookalike of proc-macro2 that nothing uses.
	v := Compare(old, Scan(krate("0.3.7", "\n[dependencies.proc-macro1]\nversion = \"1\"\n", "pub fn more() {}\n", "")))
	if v.Level != Malicious || !findingFor(v.Findings, RuleUnusedDep, "proc-macro1") {
		t.Fatalf("level %v, reasons %v", v.Level, v.Reasons)
	}
	// A build dependency used by build.rs, and a renamed target dependency.
	used := krate("0.4.0", "\n[build-dependencies]\nzzq-build = \"1\"\n\n[target.'cfg(unix)'.dependencies]\nzzq-unix = \"1\"\n",
		"#[cfg(unix)]\nextern crate zzq_unix;\n", "    zzq_build::run();\n")
	if v := Compare(old, Scan(used)); v.Level != Clean {
		t.Errorf("used crates: level %v, reasons %v", v.Level, v.Reasons)
	}
	// Dev-dependencies are for tests and examples.
	dev := krate("0.4.0", "\n[dev-dependencies]\nzzq-test = \"1\"\n", "", "")
	if v := Compare(old, Scan(dev)); v.Level != Clean {
		t.Errorf("dev-dependency: level %v, reasons %v", v.Level, v.Reasons)
	}
}

func TestCargoDepTable(t *testing.T) {
	for section, want := range map[string]string{
		"dependencies":                                      "|true",
		"build-dependencies":                                "|true",
		"dependencies.serde":                                "serde|true",
		"build-dependencies.cc":                             "cc|true",
		"target.'cfg(unix)'.dependencies":                   "|true",
		`target."cfg(windows)".dependencies.x`:              "x|true",
		"target.x86_64-pc-windows-gnu.build-dependencies.y": "y|true",
		"dev-dependencies":                                  "|false",
		"dev-dependencies.x":                                "|false",
		"package":                                           "|false",
		"features":                                          "|false",
	} {
		name, ok := cargoDepTable(section)
		if got := name + "|" + map[bool]string{true: "true", false: "false"}[ok]; got != want {
			t.Errorf("%s: got %s, want %s", section, got, want)
		}
	}
}

func TestCodeDigestIgnoresVersion(t *testing.T) {
	digest := func(fs []File) string {
		for _, f := range Scan(fs) {
			if f.Rule == RuleCodeDigest {
				return f.Snippet
			}
		}
		return ""
	}
	a, b := digest(axiosLike("1.0.0", "", "")), digest(axiosLike("1.0.1", "", ""))
	if a == "" || a != b {
		t.Errorf("version-only change: %q vs %q", a, b)
	}
	if c := digest(axiosLike("1.0.1", "", "export const y = 2;\n")); c == a {
		t.Error("code change not seen")
	}
}

func TestPyUsageOddImports(t *testing.T) {
	// A trailing comma or a bare "import" line must not crash the scan.
	u := newUsage(lockfile.PyPI, []string{"os", "yaml", "json"})
	u.py(files("pkg/a.py", "import os, \nimport\nimport  ,\nimport yaml as y, json\n"), func() bool { return false })
	for _, want := range []string{"os", "yaml", "json"} {
		if !u.names[want] {
			t.Errorf("missing %s in %v", want, u.names)
		}
	}
}

func TestUnusedDependencyWithComputedRequire(t *testing.T) {
	// lightningcss-style packages load a platform binary by computed name
	// and add new platforms without touching the code.
	pkg := func(version, opt, code string) []File {
		return files(
			"package.json", `{"name":"fancycss","version":"`+version+`","optionalDependencies":{"fancycss-linux-x64-gnu":"1"`+opt+`}}`,
			"node/index.js", code,
		)
	}
	for _, code := range []string{
		"const parts = [process.platform, process.arch];\nmodule.exports = require(`fancycss-${parts.join('-')}`);\n",
		"module.exports = require('fancycss-' + process.platform + '-' + process.arch);\n",
		"const n = 'fancycss-' + process.platform;\nmodule.exports = require(n);\n",
	} {
		v := Compare(Scan(pkg("1.0.0", "", code)), Scan(pkg("1.0.1", `,"fancycss-freebsd-riscv":"1"`, code)))
		if v.Level != Suspicious || !findingFor(v.Findings, RuleUnusedDep, "loads modules by computed name") {
			t.Errorf("%q: level %v, reasons %v", code, v.Level, v.Reasons)
		}
	}
}

func TestDependencyUsedFromBindingGyp(t *testing.T) {
	binding := gyp(`<!(node -p "require(\'napi-thing\').include")`, `<!(node -e "require('zzq-nan')")`)
	mk := func(version, deps string) []File {
		return files(
			"package.json", `{"name":"x","version":"`+version+`","dependencies":{`+deps+`}}`,
			"index.js", "module.exports = require('./build/Release/addon.node');\n",
			"binding.gyp", binding,
		)
	}
	old := Scan(mk("1.0.0", ""))
	if v := Compare(old, Scan(mk("1.1.0", `"napi-thing":"^1","zzq-nan":"^2"`))); v.Level != Clean {
		t.Errorf("helpers used from binding.gyp: level %v, reasons %v", v.Level, v.Reasons)
	}
}

func TestUnusedDependencyNamedInMetadata(t *testing.T) {
	// Naming the dependency in free-text fields does not make it used.
	old := Scan(axiosLike("1.14.0", "", ""))
	for _, extra := range []string{
		`,"keywords":["http","plain-crypto-js"]`,
		`,"description":"uses plain-crypto-js"`,
		`,"author":"plain-crypto-js","homepage":"https://x.invalid/plain-crypto-js"`,
	} {
		fs := axiosLike("1.14.1", `,"plain-crypto-js":"^4.2.1"`, "")
		fs[0].Data = append(fs[0].Data[:len(fs[0].Data)-1], []byte(extra+"}")...)
		if v := Compare(old, Scan(fs)); v.Level != Malicious {
			t.Errorf("%s: level %v, reasons %v", extra, v.Level, v.Reasons)
		}
	}
}
