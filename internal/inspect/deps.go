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
		u := newUsage(manifestEcosystem(manifest), deps)
		switch manifestEcosystem(manifest) {
		case lockfile.Npm:
			u.npm(files, s.expired)
		case lockfile.PyPI:
			u.py(files, s.expired)
		case lockfile.CratesIO:
			u.rust(files, s.expired)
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
	names   map[string]bool // the names looked for, lower case, and whether a file mentions them
	peers   map[string]bool // npm peerDependencies
	code    int             // code files searched
	dynamic string          // a file that loads modules by computed name
	room    []byte
}

// newUsage prepares a search for the names code may use for deps.
func newUsage(eco lockfile.Ecosystem, deps []string) *usage {
	u := &usage{names: map[string]bool{}, peers: map[string]bool{}}
	for _, d := range deps {
		for _, n := range importNames(eco, d) {
			u.names[n] = false
		}
	}
	return u
}

// mentions records that a file mentions a name, in any case.
func (u *usage) mentions(name []byte) {
	u.room = u.room[:0]
	for _, c := range name {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		u.room = append(u.room, c)
	}
	if seen, wanted := u.names[string(u.room)]; wanted && !seen {
		u.names[string(u.room)] = true
	}
}

func (u *usage) uses(eco lockfile.Ecosystem, dep string) bool {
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

// loadsDynamically finds require() or import() of a computed name, which no
// search can resolve: a variable, a template literal with a placeholder, or a
// string joined with "+". It is the expression
//
//	(?:^|[^\w$.])(?:require|import)\(\s*(?:[A-Za-z_$][\w$.]*\s*[),]|`[^`]*\$\{|'[^'\n]*'\s*\+|"[^"\n]*"\s*\+)
func loadsDynamically(b []byte) bool {
	isName := func(c byte) bool { return classes[c]&isWordChar != 0 || c == '$' || c == '.' }
	return anyCall(b, "require(", isName, computedName) || anyCall(b, "import(", isName, computedName)
}

// anyCall reports whether the text after some call passes test. The
// character before the call must not be part of a longer name.
func anyCall(b []byte, call string, isName func(byte) bool, test func([]byte) bool) bool {
	for i := 0; ; {
		j := bytes.Index(b[i:], []byte(call))
		if j < 0 {
			return false
		}
		at := i + j
		i = at + len(call)
		if (at == 0 || !isName(b[at-1])) && test(skipSpace(b[i:])) {
			return true
		}
	}
}

// computedName reports a first argument of require() that is computed.
func computedName(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	switch q := b[0]; {
	case q == '`':
		end := bytes.IndexByte(b[1:], '`')
		if end < 0 {
			end = len(b) - 1
		}
		return bytes.Contains(b[1:1+end], []byte("${"))
	case q == '\'' || q == '"':
		for i := 1; i < len(b) && b[i] != '\n'; i++ {
			if b[i] == q {
				rest := skipSpace(b[i+1:])
				return len(rest) > 0 && rest[0] == '+'
			}
		}
		return false
	case classes[q]&isWordChar != 0 && (q < '0' || q > '9') || q == '$':
		i := 1
		for i < len(b) && (classes[b[i]]&isWordChar != 0 || b[i] == '$' || b[i] == '.') {
			i++
		}
		rest := skipSpace(b[i:])
		return len(rest) > 0 && (rest[0] == ')' || rest[0] == ',')
	}
	return false
}

// skipSpace drops what \s* matches.
func skipSpace(b []byte) []byte {
	for len(b) > 0 && isSpace(b[0]) {
		b = b[1:]
	}
	return b
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' }

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

// npm looks for the module names a package's files mention in a
// quoted string: require('x'), require("x/sub"), import ... from 'x',
// import('x'), export ... from 'x', require.resolve('x'), and also plugin
// lists and paths like "node_modules/x". Any mention counts as a use: the
// rule is about dependencies nothing refers to at all, and a lenient search
// keeps bin scripts, "exports" targets and configuration-driven loading
// from looking unused.
func (u *usage) npm(files []File, expired func() bool) {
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
			if u.dynamic == "" && loadsDynamically(f.Data) {
				u.dynamic = f.Path
			}
		}
		data := f.Data
		if isGypFile(f.Path) {
			data = []byte(gypUnescape(string(data))) // require(\'x\') in a GYP string
		}
		quotedStrings(data, func(s []byte) { u.mentions(moduleIn(s)) })
	}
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
				if name := moduleOf(w); hasKey(u.names, name) {
					u.names[name] = true
				}
			}
		})
	}
}

func hasKey(m map[string]bool, k string) bool { _, ok := m[k]; return ok }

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

// quotedStrings calls fn with every short quoted string that looks like a
// module name or path. A string that does not qualify is skipped only up to
// the character that disqualifies it, so an apostrophe in a comment cannot
// shift the pairing of the quotes after it.
func quotedStrings(b []byte, fn func([]byte)) {
	for i := 0; i < len(b); {
		if classes[b[i]]&isQuoteChar == 0 {
			i++
			continue
		}
		j, limit := i+1, min(len(b), i+216)
		for j < limit && classes[b[j]]&isSpecifierChar != 0 {
			j++
		}
		if j < limit && b[j] == b[i] && j > i+1 {
			fn(b[i+1 : j])
			j++
		}
		i = j
	}
}

// moduleIn is moduleOf for a quoted string, without the lower case.
func moduleIn(s []byte) []byte {
	s = bytes.TrimPrefix(bytes.TrimPrefix(s, []byte("npm:")), []byte("~"))
	if i := bytes.LastIndex(s, []byte("node_modules/")); i >= 0 {
		s = s[i+len("node_modules/"):]
	}
	end := bytes.IndexByte(s, '/')
	if end < 0 {
		return s
	}
	if s[0] == '@' {
		if next := bytes.IndexByte(s[end+1:], '/'); next >= 0 {
			return s[:end+1+next]
		}
		return s
	}
	return s[:end]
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

// py looks for the modules a Python package imports, with every parent
// module ("a.b.c" mentions "a" and "a.b"). It reads what these expressions
// match:
//
//	(?m)^[ \t]*import[ \t]+([\w., \t]+)
//	(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import\b
//	\b(?:import_module|__import__)\(\s*['"]([\w.]+)['"]
//
// and, for modules with a computed name,
//
//	\b(?:import_module|__import__)\(\s*[A-Za-z_][\w.]*\s*[,)]
func (u *usage) py(files []File, expired func() bool) {
	for _, f := range files {
		if expired() {
			break
		}
		if langOf(f.Path) != langPy || isBinary(f.Data) {
			continue
		}
		u.code++
		for rest := f.Data; len(rest) > 0; {
			line := rest
			if i := bytes.IndexByte(rest, '\n'); i >= 0 {
				line, rest = rest[:i], rest[i+1:]
			} else {
				rest = nil
			}
			for len(line) > 0 && isBlank(line[0]) {
				line = line[1:]
			}
			if len(line) < 5 || line[0] != 'i' && line[0] != 'f' {
				continue
			}
			if names, ok := cutWord(line, "import"); ok {
				u.pyImport(names)
			} else if names, ok := cutWord(line, "from"); ok {
				mod := names[:pyNameLen(names)]
				after, ok := cutBlank(names[len(mod):])
				if ok && len(mod) > 0 && bytes.HasPrefix(after, []byte("import")) && (len(after) == 6 || classes[after[6]]&isWordChar == 0) {
					u.pyModule(mod)
				}
			}
		}
		isName := func(c byte) bool { return classes[c]&isWordChar != 0 }
		dynamic := false
		for _, call := range []string{"import_module(", "__import__("} {
			anyCall(f.Data, call, isName, func(arg []byte) bool {
				if len(arg) == 0 {
					return false
				}
				if arg[0] == '\'' || arg[0] == '"' {
					n := pyNameLen(arg[1:])
					if n > 0 && 1+n < len(arg) && (arg[1+n] == '\'' || arg[1+n] == '"') {
						u.pyModule(arg[1 : 1+n])
					}
				} else if n := pyNameLen(arg); n > 0 && arg[0] != '.' && (arg[0] < '0' || arg[0] > '9') {
					end := skipSpace(arg[n:])
					dynamic = dynamic || len(end) > 0 && (end[0] == ',' || end[0] == ')')
				}
				return false
			})
		}
		if dynamic && u.dynamic == "" {
			u.dynamic = f.Path
		}
	}
}

// cutWord returns what follows a word and the blanks after it.
func cutWord(line []byte, word string) ([]byte, bool) {
	if !bytes.HasPrefix(line, []byte(word)) {
		return nil, false
	}
	return cutBlank(line[len(word):])
}

func cutBlank(b []byte) ([]byte, bool) {
	n := 0
	for n < len(b) && isBlank(b[n]) {
		n++
	}
	return b[n:], n > 0
}

// pyNameLen is how much of b is a module name: [\w.]*.
func pyNameLen(b []byte) int {
	n := 0
	for n < len(b) && (classes[b[n]]&isWordChar != 0 || b[n] == '.') {
		n++
	}
	return n
}

// pyImport reads the modules of "import a, b.c as d": the first word
// between commas.
func (u *usage) pyImport(names []byte) {
	for {
		names, _ = cutBlank(names)
		mod := names[:pyNameLen(names)]
		u.pyModule(mod)
		names = names[len(mod):]
		for len(names) > 0 && (classes[names[0]]&isWordChar != 0 || names[0] == '.' || isBlank(names[0])) {
			names = names[1:]
		}
		if len(names) == 0 || names[0] != ',' {
			return
		}
		names = names[1:]
	}
}

// pyModule records a module and its parents.
func (u *usage) pyModule(mod []byte) {
	if len(mod) == 0 || mod[0] == '.' {
		return
	}
	mod = mod[:min(len(mod), 500)] // no real module path is longer, and each parent is a copy
	for i, c := range mod {
		if c == '.' {
			u.mentions(mod[:i])
		}
	}
	u.mentions(mod)
}

// rust looks for the crate names Rust code refers to, as a path
// ("name::item") or in "use name" and "extern crate name": what
//
//	\b([A-Za-z_]\w*)\s*::
//	\b(?:use|extern\s+crate)\s+([A-Za-z_]\w*)
//
// match.
func (u *usage) rust(files []File, expired func() bool) {
	for _, f := range files {
		if expired() {
			break
		}
		if langOf(f.Path) != langRust || isBinary(f.Data) {
			continue
		}
		u.code++
		b := f.Data
		for i := 0; ; {
			j := bytes.Index(b[i:], []byte("::"))
			if j < 0 {
				break
			}
			end := i + j
			i = end + 2
			for end > 0 && isSpace(b[end-1]) {
				end--
			}
			start := end
			for start > 0 && classes[b[start-1]]&isWordChar != 0 {
				start--
			}
			if start < end && (b[start] < '0' || b[start] > '9') {
				u.mentions(b[start:end])
			}
		}
		rustUses(b, u.mentions)
	}
}

// rustUses calls fn with every name after "use" or "extern crate".
func rustUses(b []byte, fn func([]byte)) {
	i, use, extern := 0, -1, -1 // the next place of each word from i on
	for {
		use, extern = nextWord(b, "use", use, i), nextWord(b, "extern", extern, i)
		if i = min(use, extern); i == len(b) {
			return
		}
		rest := b[i+3:]
		if i == extern {
			after := skipSpace(b[i+6:])
			if len(after) == len(b)-i-6 || !bytes.HasPrefix(after, []byte("crate")) {
				i++
				continue
			}
			rest = after[5:]
		}
		after := skipSpace(rest)
		n := 0
		for n < len(after) && classes[after[n]]&isWordChar != 0 {
			n++
		}
		if len(after) < len(rest) && n > 0 && (after[0] < '0' || after[0] > '9') {
			fn(after[:n])
			i = len(b) - len(after) + n
			continue
		}
		i++
	}
}

// nextWord returns the first place from offset i on where word starts and
// no other word characters come before it, or the end of b. at is the last
// result, which still holds when it is not before i.
func nextWord(b []byte, word string, at, i int) int {
	for at < i {
		j := bytes.Index(b[i:], []byte(word))
		if j < 0 {
			return len(b)
		}
		if at = i + j; at > 0 && classes[b[at-1]]&isWordChar != 0 {
			i = at + 1 // inside a longer word: at is before i again
		}
	}
	return at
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
		h.Write([]byte(f.Path))
		h.Write([]byte{0})
		for len(version) >= 3 {
			i := bytes.Index(data, []byte(version))
			if i < 0 {
				break
			}
			h.Write(data[:i])
			h.Write([]byte("\x00version\x00"))
			data = data[i+len(version):]
		}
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
