package inspect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/typo"
)

// A dependency that a release declares but that nothing in the package
// uses is how several 2026 hijacks ran their payload: the attacker adds a
// package of their own to the manifest and leaves the code alone, and the
// new package does its work in its own install script (plain-crypto-js in
// the axios releases, proc-macro1 in the arrayref crate). Scan records which
// declared dependencies the package's own files never mention; Compare
// judges the ones a release adds.

// dependencyUse records unused dependencies (RuleUnusedDep), dynamic module
// loading (RuleDynamicLoad) and a digest of the code (RuleCodeDigest).
func (s *scanner) dependencyUse(files []File) {
	declared := map[string][]string{} // manifest -> dependency names
	version := ""
	for _, x := range s.findings {
		switch x.Rule {
		case RuleDependency:
			declared[x.File] = append(declared[x.File], x.Snippet)
		case RuleVersion:
			version = x.Snippet
		}
	}
	s.codeDigest(files, version)
	for manifest, deps := range declared {
		var u usage
		switch manifestEcosystem(manifest) {
		case lockfile.Npm:
			u = npmUsage(files, s.expired)
		case lockfile.PyPI:
			u = pyUsage(files, s.expired)
		case lockfile.CratesIO:
			u = rustUsage(files, s.expired)
		}
		if s.expired() {
			return // an unfinished search would call used dependencies unused
		}
		if u.code == 0 {
			continue // nothing to search: a metadata-only or empty package
		}
		if u.dynamic != "" {
			s.meta(RuleDynamicLoad, u.dynamic, u.dynamic)
		}
		for _, d := range deps {
			if !u.uses(manifestEcosystem(manifest), d) && !exempt(manifestEcosystem(manifest), d, u.peers) {
				s.meta(RuleUnusedDep, manifest, d)
			}
		}
	}
}

// usage is what a package's own files load.
type usage struct {
	names   map[string]bool // module names mentioned, lower case
	peers   map[string]bool // npm peerDependencies
	code    int             // code files searched
	dynamic string          // a file that loads modules by computed name
}

func (u usage) uses(eco lockfile.Ecosystem, dep string) bool {
	for _, c := range importNames(eco, dep) {
		if u.names[c] {
			return true
		}
	}
	return false
}

// importNames lists the names code may use for a dependency. npm code
// uses the package name. Rust code uses the crate name with "-" turned into
// "_". A Python distribution's import name often differs from its name
// (PyYAML is "yaml", python-dateutil is "dateutil"), so common variants are
// tried; a Python miss is weaker evidence than an npm or Rust one.
func importNames(eco lockfile.Ecosystem, dep string) []string {
	d := strings.ToLower(dep)
	switch eco {
	case lockfile.CratesIO:
		return []string{strings.ReplaceAll(d, "-", "_")}
	case lockfile.PyPI:
		base := nameSeps.ReplaceAllString(strings.ReplaceAll(d, "_", "-"), "_")
		out := []string{base, strings.ReplaceAll(base, "_", "."), strings.TrimRight(base, "0123456789")}
		for _, p := range []string{"python_", "py_", "py"} {
			if strings.HasPrefix(base, p) && len(base) > len(p)+2 {
				out = append(out, strings.TrimPrefix(base, p))
			}
		}
		for _, p := range []string{"_python", "_py"} {
			if strings.HasSuffix(base, p) && len(base) > len(p)+2 {
				out = append(out, strings.TrimSuffix(base, p))
			}
		}
		if i := strings.IndexByte(base, '_'); i > 0 {
			out = append(out, base[:i]) // namespace packages: google-cloud-storage
		}
		return out
	}
	return []string{d}
}

// pluginName matches npm naming conventions for plugins, presets and shared
// configs. Tools load them by a short name from user configuration
// ("plugins: ['react']" loads eslint-plugin-react), so a package that
// bundles them seldom names them in code.
var pluginName = regexp.MustCompile(`(?:^|[-/@_.])(?:plugin|preset|config|theme)s?(?:[-/_.]|$)`)

// exempt reports dependencies whose absence from code is ordinary: type
// declarations, stub packages, plugins loaded by short name, and npm
// dependencies that are also peer dependencies (the host loads them).
func exempt(eco lockfile.Ecosystem, dep string, peers map[string]bool) bool {
	d := strings.ToLower(dep)
	switch eco {
	case lockfile.Npm:
		return strings.HasPrefix(d, "@types/") || pluginName.MatchString(d) || peers[d]
	case lockfile.PyPI:
		return strings.HasPrefix(d, "types-") || strings.HasSuffix(d, "-stubs")
	}
	return false
}

// npmSearched are the files whose quoted strings name the modules a
// package loads: code, type declarations, styles that import packages, and
// configuration files shipped with the package, and GYP files, whose
// commands load node-gyp helpers ("<!(node -p \"require('nan')\")").
var npmSearched = map[string]bool{
	".js": true, ".cjs": true, ".mjs": true, ".jsx": true, ".ts": true, ".tsx": true, ".mts": true, ".cts": true,
	".vue": true, ".svelte": true, ".astro": true, ".coffee": true, ".html": true,
	".css": true, ".scss": true, ".sass": true, ".less": true, ".styl": true,
	".json": true, ".json5": true, ".yml": true, ".yaml": true, ".sh": true,
	".gyp": true, ".gypi": true,
}

// dynamicRequire finds require() or import() of a computed name, which no
// search can resolve: a variable, a template literal with a placeholder,
// or a string joined with "+".
var dynamicRequire = regexp.MustCompile(`(?:^|[^\w$.])(?:require|import)\(\s*(?:[A-Za-z_$][\w$.]*\s*[),]|` + "`[^`]*\\$\\{" + `|'[^'\n]*'\s*\+|"[^"\n]*"\s*\+)`)

// npmUsage collects every module name a package's files mention in a
// quoted string: require('x'), require("x/sub"), import ... from 'x',
// import('x'), export ... from 'x', require.resolve('x'), and also plugin
// lists and paths like "node_modules/x". Any mention counts as a use: the
// rule is about dependencies nothing refers to at all, and a lenient search
// keeps bin scripts, "exports" targets and configuration-driven loading
// from looking unused.
func npmUsage(files []File, expired func() bool) usage {
	u := usage{names: map[string]bool{}, peers: map[string]bool{}}
	for _, f := range files {
		if expired() {
			break
		}
		base := path.Base(f.Path)
		switch {
		case f.Path == "package.json":
			u.manifestNames(f.Data)
			continue
		case base == "package-lock.json" || base == "npm-shrinkwrap.json":
			continue
		case !npmSearched[strings.ToLower(path.Ext(f.Path))] && !bytes.HasPrefix(f.Data, []byte("#!")):
			continue
		case isBinary(f.Data):
			continue
		}
		if langOf(f.Path) == langJS || bytes.HasPrefix(f.Data, []byte("#!")) {
			u.code++
			if u.dynamic == "" && dynamicRequire.Match(f.Data) {
				u.dynamic = f.Path
			}
		}
		data := f.Data
		if isGypFile(f.Path) {
			data = []byte(gypUnescape(string(data))) // require(\'x\') in a GYP string
		}
		quotedStrings(data, func(s string) { u.names[moduleOf(s)] = true })
	}
	return u
}

// manifestNames adds the names package.json mentions outside its
// dependency lists: install scripts that run a dependency's command
// ("install": "prebuild-install || node-gyp rebuild"), entry points, and
// tool settings such as "prettier": "@org/prettier-config". Free-text and
// descriptive fields (description, keywords, author, ...) cannot load a
// dependency, so naming one there does not count.
func (u *usage) manifestNames(data []byte) {
	var m map[string]any
	if json.Unmarshal(trimBOM(data), &m) != nil {
		return
	}
	if peers, ok := m["peerDependencies"].(map[string]any); ok {
		for name := range peers {
			u.peers[strings.ToLower(name)] = true
		}
	}
	for key, v := range m {
		switch key {
		case "dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "bundleDependencies",
			"bundledDependencies", "peerDependenciesMeta", "dependenciesMeta", "overrides", "resolutions", "pnpm":
			continue
		}
		if manifestText[key] || strings.HasPrefix(key, "_") {
			continue // metadata; "_id", "_from" and the like are written by npm
		}
		walkStrings(v, func(s string) {
			for _, w := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(" \t\n;&|()<>='\"`", r) }) {
				u.names[moduleOf(w)] = true
			}
		})
	}
}

// manifestText are package.json fields that describe the package and
// never load anything.
var manifestText = map[string]bool{
	"name": true, "version": true, "description": true, "keywords": true, "author": true, "contributors": true,
	"maintainers": true, "homepage": true, "repository": true, "bugs": true, "license": true, "licenses": true,
	"funding": true, "readme": true, "readmeFilename": true, "engines": true, "os": true, "cpu": true,
	"private": true, "files": true, "directories": true, "man": true, "publishConfig": true, "gitHead": true,
}

func walkStrings(v any, fn func(string)) {
	switch x := v.(type) {
	case string:
		fn(x)
	case []any:
		for _, e := range x {
			walkStrings(e, fn)
		}
	case map[string]any:
		for _, e := range x {
			walkStrings(e, fn)
		}
	}
}

// quotedStrings calls fn with every short quoted string without spaces.
// A string that does not qualify is skipped one byte at a time, so an
// apostrophe in a comment cannot shift the pairing of the quotes after it.
func quotedStrings(b []byte, fn func(string)) {
	for i := 0; i < len(b); i++ {
		q := b[i]
		if q != '\'' && q != '"' && q != '`' {
			continue
		}
		end := bytes.IndexByte(b[i+1:min(len(b), i+216)], q)
		if end <= 0 {
			continue
		}
		s := b[i+1 : i+1+end]
		if isSpecifier(s) {
			fn(string(s))
			i += end + 1
		}
	}
}

func isSpecifier(s []byte) bool {
	for _, c := range s {
		if !isAlnum(c) && !strings.ContainsRune("@/._-~:+", rune(c)) {
			return false
		}
	}
	return true
}

// moduleOf turns a module specifier into its package name:
// "@scope/name/sub" -> "@scope/name", "x/lib/y.js" -> "x",
// "~bootstrap/scss/x" -> "bootstrap", "../node_modules/x/y" -> "x".
func moduleOf(s string) string {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "npm:"), "~")
	if i := strings.LastIndex(s, "node_modules/"); i >= 0 {
		s = s[i+len("node_modules/"):]
	}
	parts := strings.SplitN(s, "/", 3)
	if strings.HasPrefix(s, "@") && len(parts) >= 2 {
		return strings.ToLower(parts[0] + "/" + parts[1])
	}
	return strings.ToLower(parts[0])
}

var (
	pyImport     = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([\w., \t]+)`)
	pyFromImport = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import\b`)
	pyLoadName   = regexp.MustCompile(`\b(?:import_module|__import__)\(\s*['"]([\w.]+)['"]`)
	pyLoadDyn    = regexp.MustCompile(`\b(?:import_module|__import__)\(\s*[A-Za-z_][\w.]*\s*[,)]`)
)

// pyUsage collects the modules a Python package imports, with every
// parent module ("a.b.c" adds "a" and "a.b").
func pyUsage(files []File, expired func() bool) usage {
	u := usage{names: map[string]bool{}}
	add := func(mod string) {
		mod = strings.ToLower(strings.TrimSpace(mod))
		if mod == "" || strings.HasPrefix(mod, ".") {
			return
		}
		mod = mod[:min(len(mod), 500)] // no real module path is longer, and each parent is a copy
		for i := range mod {
			if mod[i] == '.' {
				u.names[mod[:i]] = true
			}
		}
		u.names[mod] = true
	}
	for _, f := range files {
		if expired() {
			break
		}
		if langOf(f.Path) != langPy || isBinary(f.Data) {
			continue
		}
		u.code++
		for _, m := range pyImport.FindAllSubmatch(f.Data, -1) {
			for _, part := range strings.Split(string(m[1]), ",") {
				if f := strings.Fields(part); len(f) > 0 {
					add(f[0]) // "import a as b": the module is the first word
				}
			}
		}
		for _, re := range []*regexp.Regexp{pyFromImport, pyLoadName} {
			for _, m := range re.FindAllSubmatch(f.Data, -1) {
				add(string(m[1]))
			}
		}
		if u.dynamic == "" && pyLoadDyn.Match(f.Data) {
			u.dynamic = f.Path
		}
	}
	return u
}

var (
	rustPath = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*::`)
	rustUse  = regexp.MustCompile(`\b(?:use|extern\s+crate)\s+([A-Za-z_]\w*)`)
)

// rustUsage collects the crate names Rust code refers to, as a path
// ("name::item") or in "use name" and "extern crate name".
func rustUsage(files []File, expired func() bool) usage {
	u := usage{names: map[string]bool{}}
	for _, f := range files {
		if expired() {
			break
		}
		if langOf(f.Path) != langRust || isBinary(f.Data) {
			continue
		}
		u.code++
		for _, re := range []*regexp.Regexp{rustPath, rustUse} {
			for _, m := range re.FindAllSubmatch(f.Data, -1) {
				u.names[strings.ToLower(string(m[1]))] = true
			}
		}
	}
	return u
}

// codeDigest records a digest of every code file, with the package's own
// version blanked out (many packages write it into a VERSION constant or a
// banner). Two releases with the same digest differ only outside the code,
// usually in the manifest.
func (s *scanner) codeDigest(files []File, version string) {
	var code []File
	for _, f := range files {
		if langOf(f.Path) != langNone || isGypFile(f.Path) {
			code = append(code, f)
		}
	}
	if len(code) == 0 {
		return
	}
	sort.Slice(code, func(i, j int) bool { return code[i].Path < code[j].Path })
	h := sha256.New()
	for _, f := range code {
		data := f.Data
		if len(version) >= 3 {
			data = bytes.ReplaceAll(data, []byte(version), []byte("\x00version\x00"))
		}
		h.Write([]byte(f.Path))
		h.Write([]byte{0})
		h.Write(data)
		h.Write([]byte{0})
	}
	s.meta(RuleCodeDigest, "", hex.EncodeToString(h.Sum(nil))[:32])
}

// unusedDependencies judges the dependencies an upgrade adds that its own
// code never uses. Alone that is suspicious. It is malicious when the
// release changes no code at all (the manifest gained a dependency and
// nothing else did) or when the dependency's name imitates a popular
// package, unless the package loads modules by computed names, which no
// search can resolve (lightningcss-style packages add platform binaries
// that way without changing code). Python import names often differ from distribution
// names, so a Python miss never goes beyond suspicious.
func unusedDependencies(old, new []Finding) signal {
	had := map[string]bool{}
	oldManifest := false
	var oldDigest, newDigest, dynamic string
	for _, x := range old {
		switch x.Rule {
		case RuleVersion:
			oldManifest = true
		case RuleDependency:
			had[x.File+"\x00"+strings.ToLower(x.Snippet)] = true
		case RuleCodeDigest:
			oldDigest = x.Snippet
		}
	}
	if !oldManifest {
		return signal{}
	}
	for _, x := range new {
		switch x.Rule {
		case RuleCodeDigest:
			newDigest = x.Snippet
		case RuleDynamicLoad:
			dynamic = x.File
		}
	}
	sameCode := oldDigest != "" && oldDigest == newDigest
	var p signal
	var plain, unchanged, lookalike []string
	for _, x := range new {
		if x.Rule != RuleUnusedDep || had[x.File+"\x00"+strings.ToLower(x.Snippet)] {
			continue
		}
		eco := manifestEcosystem(x.File)
		if typo.Known(eco, x.Snippet) {
			continue // well-known packages are ordinary additions
		}
		match, imitates := typo.Check(eco, x.Snippet)
		note := x.Snippet + ": added in this release; no file in the package imports or mentions it"
		level := Suspicious
		switch {
		case eco == lockfile.PyPI:
			note = x.Snippet + ": added in this release; no Python file imports it under a likely name"
			plain = append(plain, x.Snippet)
		case sameCode && dynamic == "":
			level = Malicious
			note += "; no code file changed"
			unchanged = append(unchanged, x.Snippet)
		case imitates && dynamic == "":
			level = Malicious
			note += "; the name imitates " + match.Target
			lookalike = append(lookalike, x.Snippet+" (imitates "+match.Target+")")
		default:
			if dynamic != "" {
				note = x.Snippet + ": added in this release; not named in the code, but " + dynamic + " loads modules by computed name"
			}
			plain = append(plain, x.Snippet)
		}
		p.level = max(p.level, level)
		p.findings = append(p.findings, Finding{Rule: RuleUnusedDep, File: x.File, Snippet: shorten(note)})
	}
	if len(unchanged) > 0 {
		p.reasons = append(p.reasons, "adds a dependency that nothing in the package uses, in a release that changes no code: "+nameList(unchanged))
	}
	if len(lookalike) > 0 {
		p.reasons = append(p.reasons, "adds a dependency that nothing in the package uses, with a lookalike name: "+nameList(lookalike))
	}
	if len(plain) > 0 && p.level == Suspicious {
		p.reasons = append(p.reasons, "adds a dependency that nothing in the package uses: "+nameList(plain))
	}
	return p
}
