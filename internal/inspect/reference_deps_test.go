package inspect

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// The searches in deps.go as they were, with expressions and without looking
// for certain names only.

// usage is what a package's own files load.
type refUsage struct {
	names   map[string]bool // module names mentioned, lower case
	peers   map[string]bool // npm peerDependencies
	code    int             // code files searched
	dynamic string          // a file that loads modules by computed name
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
func refNpm(files []File, expired func() bool) refUsage {
	u := refUsage{names: map[string]bool{}, peers: map[string]bool{}}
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
		refQuotedStrings(data, func(s string) { u.names[moduleOf(s)] = true })
	}
	return u
}

// quotedStrings calls fn with every short quoted string without spaces.
// A string that does not qualify is skipped one byte at a time, so an
// apostrophe in a comment cannot shift the pairing of the quotes after it.
func refQuotedStrings(b []byte, fn func(string)) {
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

var (
	pyImport     = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([\w., \t]+)`)
	pyFromImport = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import\b`)
	pyLoadName   = regexp.MustCompile(`\b(?:import_module|__import__)\(\s*['"]([\w.]+)['"]`)
	pyLoadDyn    = regexp.MustCompile(`\b(?:import_module|__import__)\(\s*[A-Za-z_][\w.]*\s*[,)]`)
)

// pyUsage collects the modules a Python package imports, with every
// parent module ("a.b.c" adds "a" and "a.b").
func refPy(files []File, expired func() bool) refUsage {
	u := refUsage{names: map[string]bool{}}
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
	rustPath  = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*::`)
	rustUseRe = regexp.MustCompile(`\b(?:use|extern\s+crate)\s+([A-Za-z_]\w*)`)
)

// rustUsage collects the crate names Rust code refers to, as a path
// ("name::item") or in "use name" and "extern crate name".
func refRust(files []File, expired func() bool) refUsage {
	u := refUsage{names: map[string]bool{}}
	for _, f := range files {
		if expired() {
			break
		}
		if langOf(f.Path) != langRust || isBinary(f.Data) {
			continue
		}
		u.code++
		for _, re := range []*regexp.Regexp{rustPath, rustUseRe} {
			for _, m := range re.FindAllSubmatch(f.Data, -1) {
				u.names[strings.ToLower(string(m[1]))] = true
			}
		}
	}
	return u
}

func (u *refUsage) manifestNames(data []byte) {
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
