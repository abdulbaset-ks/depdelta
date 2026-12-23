package inspect

import (
	"bytes"
	"encoding/json"
	"hash/maphash"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Tests, examples and scripts are not scanned, because they do not run when a
// package is used. But the name of a folder proves nothing: these are the
// files in such folders that ordinary code of the package loads, and those
// that are its main file or one of its commands.

// loader finds them.
type loader struct {
	r       *runner
	name    string              // of the npm package, which may import itself
	modules map[string][]string // Python files by the name they are imported with
	crate   map[string][]string // Rust files by the name of their module
	odd     map[string][]string // JavaScript files with unusual characters in their path, by name
	queue   []string
	seed    maphash.Seed
	tried   map[uint64]bool // what was looked up before, hashed as it can be long
}

// again reports whether something was looked up before.
func (l *loader) again(kind byte, name string) bool {
	var h maphash.Hash
	h.SetSeed(l.seed)
	_ = h.WriteByte(kind)
	_, _ = h.WriteString(name)
	k := h.Sum64()
	if l.tried[k] {
		return true
	}
	l.tried[k] = true
	return false
}

func (s *scanner) loadedCode(r *runner, files []File) {
	l := &loader{r: r, modules: map[string][]string{}, crate: map[string][]string{}, odd: map[string][]string{}, seed: maphash.MakeSeed(), tried: map[uint64]bool{}}
	aux := map[lang]bool{}
	tops := map[string]string{}
	for _, f := range files {
		lang := langOf(f.Path)
		if lang == langNone || !isAuxiliary(f.Path) {
			continue
		}
		aux[lang] = true
		switch lang {
		case langPy:
			// Several files can have one name. Which of them Python takes
			// depends on how the package is installed, so all count.
			name := pyModule(f.Path)
			l.modules[name] = append(l.modules[name], f.Path)
			if top := l.top(path.Dir(f.Path), tops); top != "" {
				if in := pyModule(strings.TrimPrefix(f.Path, top+"/")); in != name {
					l.modules[in] = append(l.modules[in], f.Path)
				}
			}
		case langRust:
			name := strings.TrimSuffix(path.Base(f.Path), ".rs")
			if name == "mod" {
				name = path.Base(path.Dir(f.Path))
			}
			l.crate[name] = append(l.crate[name], f.Path)
		case langJS:
			if strings.ContainsFunc(f.Path, func(c rune) bool { return c >= 0x80 || !pathByte[c] }) {
				base := path.Base(f.Path)
				stem := strings.TrimSuffix(base, path.Ext(base))
				l.odd[base] = append(l.odd[base], f.Path)
				l.odd[stem] = append(l.odd[stem], f.Path)
			}
		}
	}
	for _, f := range files {
		if inWheelScripts(f.Path) {
			l.load(f.Path, langPy)
		}
		if isEntryPoints(f.Path) {
			if cutShort(f) {
				s.missFile(f)
			}
			for _, m := range entryPoint.FindAllSubmatch(f.Data, -1) {
				l.module(string(m[1]))
			}
		}
	}
	if f, ok := r.files["package.json"]; ok {
		l.manifest(f)
	}
	if f, ok := r.files["Cargo.toml"]; ok {
		l.cargo(f)
	}
	for _, f := range files {
		if s.expired() {
			return
		}
		lang := langOf(f.Path)
		if as, ok := s.runsAs[f.Path]; ok {
			lang = as
		}
		if aux[lang] && (!isAuxiliary(f.Path) || s.installFiles[f.Path] > 0) {
			l.follow(f, lang)
		}
	}
	for len(l.queue) > 0 && !s.expired() {
		p := l.queue[0]
		l.queue = l.queue[1:]
		lang := langOf(p)
		if as, ok := s.runsAs[p]; ok {
			lang = as
		}
		if aux[lang] {
			l.follow(r.files[p], lang)
		}
	}
}

// isEntryPoints reports the file that lists the commands of a Python package.
func isEntryPoints(p string) bool {
	return strings.HasSuffix(p, ".dist-info/entry_points.txt") || strings.HasSuffix(p, ".egg-info/entry_points.txt")
}

// top is the folder that holds the outermost Python package a folder is in,
// or "" when that is the root of the archive.
func (l *loader) top(dir string, known map[string]string) string {
	if dir == "." {
		return ""
	}
	if t, ok := known[dir]; ok {
		return t
	}
	parent := path.Dir(dir)
	t := ""
	if _, ok := l.r.files[parent+"/__init__.py"]; ok && parent != "." {
		t = l.top(parent, known)
	} else if _, ok := l.r.files[dir+"/__init__.py"]; ok && parent != "." {
		t = parent
	}
	known[dir] = t
	return t
}

// load records that ordinary use of the package runs a file.
func (l *loader) load(p string, as lang) {
	s := l.r.s
	f, ok := l.r.files[p]
	if !ok || s.loaded[p] || s.installFiles[p] > 0 || langOf(p) != langNone && langOf(p) != langShell && !isAuxiliary(p) {
		return // scanned anyway
	}
	if langOf(p) == langNone {
		if !bytes.HasPrefix(f.Data, []byte("#!")) {
			return
		}
		if named := shebang(f.Data); named != langNone {
			as = named
		}
		s.runsAs[p] = as
	}
	s.loaded[p] = true
	l.queue = append(l.queue, p)
}

// follow finds what a file loads.
func (l *loader) follow(f File, as lang) {
	switch as {
	case langJS:
		l.js(f)
	case langPy:
		l.py(f)
	case langRust:
		l.rust(f)
	}
}

// manifest goes through the files that package.json names: the main file,
// what may be imported by path, and the commands.
func (l *loader) manifest(f File) {
	var pkg map[string]json.RawMessage
	if json.Unmarshal(trimBOM(f.Data), &pkg) != nil {
		return
	}
	_ = json.Unmarshal(pkg["name"], &l.name)
	var walk func(v any)
	walk = func(v any) {
		if l.r.s.expired() {
			return
		}
		switch v := v.(type) {
		case string:
			if strings.Contains(v, "*") && len(v) < maxName {
				l.pattern(path.Clean(v))
			} else {
				l.path(v)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	for _, key := range []string{"main", "module", "browser", "exports", "imports", "bin", "react-native", "jsnext:main", "es2015"} {
		var v any
		if json.Unmarshal(pkg[key], &v) == nil {
			walk(v)
		}
	}
	// Every file in this folder is a command.
	var dirs map[string]json.RawMessage
	var bin string
	if json.Unmarshal(pkg["directories"], &dirs) == nil && json.Unmarshal(dirs["bin"], &bin) == nil && bin != "" && len(bin) < maxName {
		in := strings.TrimPrefix(path.Clean("/"+bin)+"/", "/")
		in = strings.TrimPrefix(in, "/") // the root
		for name := range l.r.files {
			if strings.HasPrefix(name, in) {
				l.load(name, langJS)
			}
		}
	}
}

// pattern loads the files that a name with "*" in "exports" stands for.
func (l *loader) pattern(p string) {
	if !isAuxiliary(p) || l.again('*', p) {
		return // everything else is scanned anyway, unless it is exported by "*"
	}
	before, after, _ := strings.Cut(p, "*")
	for name := range l.r.files {
		if len(name) >= len(before)+len(after) && strings.HasPrefix(name, before) && strings.HasSuffix(name, after) && langOf(name) != langNone {
			l.load(name, langNone)
		}
	}
}

func (l *loader) path(p string) {
	if len(p) > maxName {
		return
	}
	if p = path.Clean(p); p == ".." || strings.HasPrefix(p, "../") {
		return
	}
	p = strings.TrimPrefix(p, "/")
	if p == "." {
		p = ""
	}
	if p != "" && !l.r.bases[path.Base(p)] || l.again('/', p) || l.r.s.expired() {
		return
	}
	if f := l.r.find(p, langNone); f != "" {
		l.load(f, langJS)
	}
}

func (l *loader) js(f File) {
	dir := path.Dir(f.Path)
	l.r.strings(f.Data, func(parts [][]byte) {
		for _, b := range parts {
			l.ref(dir, b, false)
		}
		// path.join(__dirname, "test", "x.js")
		if len(parts) > 1 {
			l.path(path.Join(dir, string(bytes.Join(parts, []byte("/")))))
		} else if len(parts) == 1 {
			l.ref(dir, parts[0], true)
		}
	})
	l.unusual(f.Data, dir)
}

// ref loads what a string in a file in dir may name. With joined, it may also
// be the end of a path: path.join(__dirname, "test/x.js"), __dirname + "/test/x.js".
func (l *loader) ref(dir string, b []byte, joined bool) {
	switch {
	case len(b) == 0:
		return
	// "." and ".." load the folder's index file.
	case bytes.HasPrefix(b, []byte("./")) || bytes.HasPrefix(b, []byte("..")) || len(b) == 1 && b[0] == '.':
		l.path(path.Join(dir, string(b)))
		return
	case l.name != "" && len(b) > len(l.name) && b[len(l.name)] == '/' && string(b[:len(l.name)]) == l.name:
		l.path(string(b[len(l.name)+1:]))
	}
	if joined && bytes.IndexByte(b, '/') >= 0 && b[0] != '.' {
		l.path(path.Join(dir, string(b)))
	}
}

// unusual finds paths that are written in another way than most: with
// escapes, "?" or "#" after the name, ${__dirname} before it, or characters that are
// rare in names.
func (l *loader) unusual(data []byte, dir string) {
	// How far the string that a quote starts is known not to end. A quote of
	// the same kind before that is an escaped one.
	var open [256]int
	for i := 0; i < len(data); i++ {
		if !isQuote(data[i]) {
			continue
		}
		if l.r.s.expired() {
			return
		}
		q, end, special, slash := data[i], i+1, len(l.odd) > 0, len(l.odd) > 0
		if end < open[q] {
			end, special, slash = open[q], true, true
		}
		for ; end < len(data) && end-i < maxName && data[end] != q && data[end] != '\n'; end++ {
			switch data[end] {
			case '\\':
				special = true
				end++
			case '?', '#', '$', '%':
				special = true
			case '/', '.':
				slash = true
			}
		}
		if end >= len(data) || data[end] != q {
			open[q] = end
			continue
		}
		// The end may be the start of another: the quote before may be one
		// in a comment.
		if !special || !slash {
			continue
		}
		b := unescape(data[i+1 : end])
		if bytes.HasPrefix(b, []byte("${")) { // ${__dirname}
			_, b, _ = bytes.Cut(b, []byte("}"))
		}
		if len(l.odd) > 0 {
			// path.join(__dirname, "test", "a+b.js")
			for _, p := range l.odd[path.Base(string(b))] {
				l.load(p, langJS)
			}
		}
		l.ref(dir, b, true)
		if u, err := url.PathUnescape(string(b)); err == nil && u != string(b) {
			l.ref(dir, []byte(u), true) // import() takes URLs
		}
		if cut := bytes.IndexAny(b, "?#"); cut > 0 {
			l.ref(dir, b[:cut], true)
		}
	}
}

// unescape is the text of a JavaScript string.
func unescape(b []byte) []byte {
	if bytes.IndexByte(b, '\\') < 0 {
		return b
	}
	var out []byte
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' || i+1 == len(b) {
			out = append(out, b[i])
			continue
		}
		i++
		if b[i] == '\n' {
			continue // the string goes on in the next line
		}
		if n := bytes.IndexFunc(b[i:min(len(b), i+3)], func(c rune) bool { return c < '0' || c > '7' }); n != 0 && b[i] <= '7' && b[i] >= '0' {
			if n < 0 {
				n = min(len(b), i+3) - i
			}
			v, _ := strconv.ParseUint(string(b[i:i+n]), 8, 32)
			out = append(out, string(rune(v))...)
			i += n - 1
			continue
		}
		digits := ""
		next := i
		switch rest := b[i+1:]; {
		case b[i] == 'x' && len(rest) >= 2:
			digits, next = string(rest[:2]), i+2
		case b[i] == 'u' && len(rest) >= 1 && rest[0] == '{':
			if n := bytes.IndexByte(rest, '}'); n > 0 {
				digits, next = string(rest[1:n]), i+1+n
			}
		case b[i] == 'u' && len(rest) >= 4:
			digits, next = string(rest[:4]), i+4
		}
		if n, err := strconv.ParseUint(digits, 16, 32); err == nil {
			out = append(out, string(rune(n))...)
			i = next
		} else {
			out = append(out, b[i])
		}
	}
	return out
}

var (
	entryPoint = regexp.MustCompile(`(?m)(?:^|\r)[^\r\n=]+=[ \t]*([^\s:\[]+)`)
	pyDynamic  = regexp.MustCompile(`^(?:import_module|import__|module)\s*\(\s*(?:\w+\s*=\s*)?[rRuU]?['"](\.*[\w.]+)['"]`)
	rustModule = regexp.MustCompile(`\bmod\s+(?:r#)?(\w+)\s*([;{])`)
	rustRoot   = regexp.MustCompile(`(?:^|[\s{,.])path\s*=\s*["']([^"'\n]{1,500}\.rs)["']`)
	rustBuild  = regexp.MustCompile(`(?m)(?:^|[\s{,.])["']?build["']?\s*=\s*["']([^"'\n]{1,500})["']`)
	rustFile   = regexp.MustCompile(`(?:#\[path\s*=\s*|include!\s*\(\s*)"([^"\n]{1,500})"`)
)

// pyModule is the name a file is imported with, without the folders a source
// archive may keep its packages in.
func pyModule(p string) string {
	p = strings.TrimSuffix(strings.TrimSuffix(p, path.Ext(p)), "/__init__")
	if p == "__init__" {
		return "" // the root of the archive is the package
	}
	for _, d := range []string{"src/", "lib/", "python/"} {
		p = strings.TrimPrefix(p, d)
	}
	if d, rest, ok := strings.Cut(p, "/"); ok && strings.HasSuffix(d, ".data") {
		if kind, in, ok := strings.Cut(rest, "/"); ok && (kind == "purelib" || kind == "platlib") {
			p = in
		}
	}
	return strings.ReplaceAll(p, "/", ".")
}

// module loads a Python module, and with it the packages it is in.
func (l *loader) module(name string) {
	l.named(name)
	if _, ok := l.r.files["__init__.py"]; ok {
		// The root of the archive is the package, whose name is not in it.
		_, name, _ = strings.Cut(name, ".")
		l.named(name)
	}
}

func (l *loader) named(name string) {
	for len(name) < maxName && name != "" && len(l.modules) > 0 {
		if l.again('.', name) || l.r.s.expired() {
			return // and so were the packages it is in
		}
		for _, p := range l.modules[name] {
			l.load(p, langPy)
		}
		i := strings.LastIndexByte(name, '.')
		if i < 0 {
			return
		}
		name = name[:i]
	}
}

func (l *loader) py(f File) {
	if len(l.modules) == 0 {
		return
	}
	pkg := pyModule(f.Path) // the package that relative names start from
	if path.Base(f.Path) != "__init__.py" {
		pkg = parentModule(pkg)
	}
	absolute := func(name string) string {
		rest := strings.TrimLeft(name, ".")
		up := len(name) - len(rest)
		if up == 0 {
			return name
		}
		base := pkg
		for ; up > 1; up-- {
			base = parentModule(base)
		}
		return strings.Trim(base+"."+rest, ".")
	}
	data := f.Data
	var skipped tailSpan
	for i := 0; !l.r.s.expired(); i++ {
		n := bytes.Index(data[i:], []byte("import"))
		if n < 0 {
			break
		}
		i += n
		if m := pyDynamic.FindSubmatch(data[i:min(len(data), i+maxName)]); m != nil {
			l.module(absolute(string(m[1])))
			continue
		}
		rest := data[i+len("import"):]
		if len(rest) > 0 && isWord(rest[0]) {
			continue
		}
		name, plain, ok := importedFrom(data[:i])
		if !ok {
			continue
		}
		from := ""
		if name != "" {
			from = absolute(name)
			l.module(from)
		}
		l.imported(rest, &skipped, func(item string) {
			l.module(strings.Trim(from+"."+item, "."))
			if plain && name != "" {
				l.module(item)
			}
		})
	}
	for i := 0; ; i++ { // runpy.run_module("x.y")
		n := bytes.Index(data[i:], []byte("run_module"))
		if n < 0 {
			return
		}
		i += n
		if m := pyDynamic.FindSubmatch(data[i+len("run_") : min(len(data), i+maxName)]); m != nil {
			l.module(absolute(string(m[1])))
		}
	}
}

// tailSpan is a part of a file, counted from its end.
type tailSpan struct{ from, to int }

// imported calls fn with the names in the list after the word "import". The
// list ends at the first thing that cannot be in one.
func (l *loader) imported(b []byte, skipped *tailSpan, fn func(string)) {
	open := false // in parentheses
	words := 0    // since the last comma
	for i := 0; i < len(b); {
		switch c := b[i]; {
		case c == ' ' || c == '\t' || c == '\f' || open && (c == '\n' || c == '\r'):
			i++
		case c == '\\' && i+1 < len(b) && (b[i+1] == '\n' || b[i+1] == '\r'):
			if i += 2; b[i-1] == '\r' && i < len(b) && b[i] == '\n' {
				i++
			}
		case c == '(' && !open && words == 0:
			open = true
			i++
		case c == '#' && open:
			// The same comments may follow many lists: b always ends where the
			// file does, so a place is known by what is left after it.
			if left := len(b) - i; left <= skipped.from && left > skipped.to {
				i = len(b) - skipped.to
				continue
			}
			skipped.from = len(b) - i
			for comment := true; i < len(b) && (comment || b[i] <= ' ' || b[i] == '#'); i++ {
				comment = b[i] == '#' || comment && b[i] != '\n' && b[i] != '\r'
			}
			skipped.to = len(b) - i
		case c == ',':
			words = 0
			i++
		case isWord(c) || c == '.' || c >= 0x80:
			start := i
			for i < len(b) && (isWord(b[i]) || b[i] == '.' || b[i] >= 0x80) {
				i++
			}
			if words++; words == 1 {
				if l.r.s.expired() {
					return
				}
				if i-start < maxName {
					fn(string(b[start:i]))
				}
			} else if words == 2 && string(b[start:i]) != "as" || words > 3 {
				return
			}
		default:
			return
		}
	}
}

// importedFrom looks at what comes before the word "import". It reports
// whether that makes it a statement, and the name after "from" if there is
// one. With plain, it may also be a statement without that name: the line
// before ends in a backslash, which means nothing in a comment.
func importedFrom(before []byte) (name string, plain, ok bool) {
	const space = " \t\f\\\r\n"
	b := bytes.TrimRight(before[max(0, len(before)-maxName):], " \t\f")
	if len(b) == 0 || strings.IndexByte(";:'\"", b[len(b)-1]) >= 0 {
		return "", true, true // or in exec("import x")
	}
	if last := b[len(b)-1]; last == '\n' || last == '\r' {
		// "from x \" may end the line before.
		if !bytes.HasSuffix(bytes.TrimRight(b, "\r\n"), []byte("\\")) {
			return "", true, true
		}
		plain = true
	}
	b = bytes.TrimRight(b, space)
	i := len(b)
	for i > 0 && (isAlnum(b[i-1]) || b[i-1] == '_' || b[i-1] == '.' || b[i-1] >= 0x80) {
		i--
	}
	name = string(b[i:])
	if b = bytes.TrimRight(b[:i], space); len(b) == i { // "from.x import"
		if at := strings.IndexByte(name, '.'); at >= 0 && name[:at] == "from" {
			return name[at:], plain, true
		}
		return "", plain, plain
	}
	if name != "" && bytes.HasSuffix(b, []byte("from")) && (len(b) == 4 || !isWord(b[len(b)-5])) {
		return name, plain, true
	}
	return "", plain, plain
}

func parentModule(name string) string {
	return name[:max(0, strings.LastIndexByte(name, '.'))]
}

// buildScript marks the file that Cargo.toml names to run when the crate is
// built. A build.rs in the root is one without that.
func (s *scanner) buildScript(f File, r *runner) {
	for _, m := range rustBuild.FindAllSubmatch(f.Data, -1) {
		p := path.Clean(string(m[1]))
		if _, ok := r.files[p]; ok && s.installFiles[p] == 0 {
			s.installFiles[p] = 1
			if langOf(p) != langRust {
				s.runsAs[p] = langRust
			}
		}
	}
}

// cargo loads the files that Cargo.toml names for the library and commands.
func (l *loader) cargo(f File) {
	skip := false
	for line := range bytes.SplitSeq(f.Data, []byte("\n")) {
		if l.r.s.expired() {
			return
		}
		if t := bytes.TrimSpace(line); len(t) > 0 && t[0] == '[' {
			section := strings.Trim(strings.SplitN(string(t[:min(len(t), 100)]), "]", 2)[0], "[ \t")
			skip = section == "test" || section == "example" || section == "bench"
		}
		if !skip {
			for _, m := range rustRoot.FindAllSubmatch(line, -1) {
				l.load(path.Clean(string(m[1])), langRust)
			}
		}
	}
}

func (l *loader) rust(f File) {
	dir := path.Dir(f.Path)
	// Modules are next to the file, or in a folder with its name. That depends
	// on how the file itself is loaded, so both count.
	bases := []string{dir, path.Join(dir, strings.TrimSuffix(path.Base(f.Path), ".rs"))}
	inline := map[string]bool{} // modules with their contents in this file
	var declared []string
	for _, m := range rustModule.FindAllSubmatchIndex(f.Data, -1) {
		name := string(f.Data[m[2]:m[3]])
		if l.r.s.expired() {
			return
		}
		if f.Data[m[4]] == '{' {
			if !inline[name] && !onlyForTests(f.Data[:m[0]]) {
				inline[name] = true
			}
		} else if len(l.crate[name]) > 0 && !onlyForTests(f.Data[:m[0]]) {
			declared = append(declared, name)
			if len(declared) > 1 && declared[len(declared)-2] == name {
				declared = declared[:len(declared)-1]
			}
		}
	}
	for _, name := range declared {
		if l.again('r', f.Path+"\n"+name) {
			continue
		}
		for _, p := range l.crate[name] {
			if l.r.s.expired() {
				return
			}
			at := path.Dir(p) // the folder the module is declared for
			if path.Base(p) == "mod.rs" {
				at = path.Dir(at)
			}
			for _, base := range bases {
				if inModule(at, base, inline) {
					l.load(p, langRust)
				}
			}
		}
	}
	for _, m := range rustFile.FindAllSubmatch(f.Data, -1) {
		l.load(path.Join(dir, string(m[1])), langRust)
	}
}

// inModule reports a folder that is base, or below it in folders for modules
// that are written inside another file: mod a { mod b; } is in a/b.rs.
func inModule(dir, base string, inline map[string]bool) bool {
	if dir == base {
		return true
	}
	rest := dir
	if base != "." {
		var ok bool
		if rest, ok = strings.CutPrefix(dir, base+"/"); !ok {
			return false
		}
	}
	for d := range strings.SplitSeq(rest, "/") {
		if !inline[d] {
			return false
		}
	}
	return true
}

// onlyForTests reports whether what comes before a Rust module leaves it out
// of the crate that is built: #[cfg(test)].
func onlyForTests(before []byte) bool {
	b := before[max(0, len(before)-1000):]
	b = bytes.TrimSpace(b)
	if bytes.HasSuffix(b, []byte("pub")) {
		b = b[:len(b)-3]
	} else if bytes.HasSuffix(b, []byte(")")) {
		if i := bytes.LastIndex(b, []byte("pub")); i >= 0 {
			b = b[:i]
		}
	}
	for {
		b = bytes.TrimSpace(b)
		// Attributes in comments do not count.
		start := bytes.LastIndexByte(b, '\n') + 1
		if i := bytes.Index(b[start:], []byte("//")); i >= 0 {
			b = b[:start+i]
			continue
		}
		i := bytes.LastIndex(b, []byte("#["))
		if i < 0 || b[len(b)-1] != ']' {
			return false
		}
		if a := b[i:]; bytes.HasPrefix(a, []byte("#[cfg(test)")) || bytes.HasPrefix(a, []byte("#[cfg(all(test,")) {
			// Not when the line it is on is a comment.
			start := bytes.LastIndexByte(b[:i], '\n') + 1
			return !bytes.Contains(b[start:i], []byte("//"))
		}
		b = b[:i]
	}
}

// inWheelScripts reports a file that pip installs as a command.
func inWheelScripts(p string) bool {
	d, rest, ok := strings.Cut(p, "/")
	return ok && strings.HasSuffix(d, ".data") && strings.HasPrefix(rest, "scripts/")
}

// shebang is the language of the program that the first line of a script
// names.
func shebang(data []byte) lang {
	line, _, _ := bytes.Cut(data, []byte("\n"))
	if !bytes.HasPrefix(line, []byte("#!")) {
		return langNone
	}
	found := langNone
	for _, w := range strings.FieldsFunc(string(line[2:]), func(c rune) bool { return c == ' ' || c == '/' || c == '\r' }) {
		if i, ok := interpreter(w); ok {
			found = i
		}
	}
	return found
}
