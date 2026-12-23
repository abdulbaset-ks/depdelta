package inspect

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// Tests, examples and scripts are not scanned, because they do not run when a
// package is used. But the name of a folder proves nothing: these are the
// files in such folders that ordinary code of the package loads, and those
// that are its main file or one of its commands.

// loader finds them.
type loader struct {
	r       *runner
	name    string            // of the npm package, which may import itself
	modules map[string]string // Python files by the name they are imported with
	queue   []string
}

func (s *scanner) loadedCode(r *runner, files []File) {
	l := &loader{r: r, modules: map[string]string{}}
	aux := map[lang]bool{}
	for _, f := range files {
		if lang := langOf(f.Path); lang != langNone && isAuxiliary(f.Path) {
			aux[lang] = true
			if lang == langPy {
				l.modules[pyModule(f.Path)] = f.Path
			}
		}
	}
	for _, f := range files {
		if inWheelScripts(f.Path) {
			l.load(f.Path, langPy)
		}
		if strings.HasSuffix(f.Path, ".dist-info/entry_points.txt") || strings.HasSuffix(f.Path, ".egg-info/entry_points.txt") {
			for _, m := range entryPoint.FindAllSubmatch(f.Data, 1000) {
				l.module(string(m[1]))
			}
		}
	}
	if f, ok := r.files["package.json"]; ok {
		l.manifest(f)
	}
	for _, f := range files {
		if s.expired() {
			return
		}
		if lang := langOf(f.Path); aux[lang] && !isAuxiliary(f.Path) {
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

// load records that ordinary use of the package runs a file.
func (l *loader) load(p string, as lang) {
	s := l.r.s
	f, ok := l.r.files[p]
	if !ok || s.loaded[p] || s.installFiles[p] > 0 || langOf(p) != langNone && !isAuxiliary(p) {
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
	n := 0
	var walk func(v any)
	walk = func(v any) {
		if n++; n > 10000 {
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
}

// pattern loads the files that a name with "*" in "exports" stands for.
func (l *loader) pattern(p string) {
	if !isAuxiliary(p) {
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
	if f := l.r.find(p, langNone); f != "" {
		l.load(f, langJS)
	}
}

func (l *loader) js(f File) {
	dir := path.Dir(f.Path)
	l.r.strings(f.Data, func(parts [][]byte) {
		for _, b := range parts {
			// "." and ".." load the folder's index file.
			if bytes.HasPrefix(b, []byte("./")) || bytes.HasPrefix(b, []byte("..")) || len(b) == 1 && b[0] == '.' {
				l.path(path.Join(dir, string(b)))
			} else if l.name != "" && len(b) > len(l.name) && b[len(l.name)] == '/' && string(b[:len(l.name)]) == l.name {
				l.path(string(b[len(l.name)+1:]))
			}
		}
		// path.join(__dirname, "test", "x.js")
		if len(parts) > 1 {
			joined := string(bytes.Join(parts, []byte("/")))
			l.path(path.Join(dir, joined))
		} else if len(parts) == 1 && bytes.IndexByte(parts[0], '/') >= 0 && parts[0][0] != '.' {
			// path.join(__dirname, "test/x.js"), __dirname + "/test/x.js"
			l.path(path.Join(dir, string(parts[0])))
		}
	})
}

var (
	entryPoint = regexp.MustCompile(`(?m)^[^#;\[\n=]+=\s*([\w.]+)`)
	pyDynamic  = regexp.MustCompile(`^(?:import_module|import__|module)\s*\(\s*['"](\.*[\w.]+)['"]`)
	rustModule = regexp.MustCompile(`(?m)^[ \t]*(?:pub(?:\([^)\n]*\))?[ \t]+)?mod[ \t]+(?:r#)?(\w+)[ \t]*;`)
	rustFile   = regexp.MustCompile(`(?:#\[path\s*=\s*|include!\s*\(\s*)"([^"\n]{1,500})"`)
)

// pyModule is the name a file is imported with, without the folders a source
// archive may keep its packages in.
func pyModule(p string) string {
	p = strings.TrimSuffix(strings.TrimSuffix(p, path.Ext(p)), "/__init__")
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
	for len(name) < maxName && name != "" {
		if p, ok := l.modules[name]; ok {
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
	closed := true // whether there can be another ")"
	for i := 0; ; i++ {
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
		name, ok := importedFrom(data[:i])
		if !ok {
			continue
		}
		from := ""
		if name != "" {
			from = absolute(name)
			l.module(from)
		}
		rest = bytes.TrimLeft(rest, " \t")
		if len(rest) > 0 && rest[0] == '(' {
			end := -1
			if closed {
				end = bytes.IndexByte(rest, ')')
			}
			if closed = end >= 0; !closed {
				continue
			}
			rest = rest[1:end]
		} else {
			end := 0
			for end < len(rest) && rest[end] != ';' && rest[end] != '#' && (rest[end] != '\n' || end > 0 && (rest[end-1] == '\\' || rest[end-1] == '\r' && end > 1 && rest[end-2] == '\\')) {
				end++
			}
			rest = rest[:end]
		}
		for line := range bytes.SplitSeq(rest, []byte("\n")) {
			line, _, _ = bytes.Cut(line, []byte("#"))
			for item := range bytes.SplitSeq(line, []byte(",")) {
				if w := bytes.Fields(bytes.TrimRight(item, "\\ \t\r")); len(w) > 0 && len(w[0]) < maxName {
					l.module(strings.Trim(from+"."+string(w[0]), "."))
				}
			}
		}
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

// importedFrom looks at what comes before the word "import". It reports
// whether that makes it a statement, and the name after "from" if there is one.
func importedFrom(before []byte) (name string, ok bool) {
	const space = " \t\\\r\n"
	// "from x \" may end the line before.
	b := bytes.TrimRight(before[max(0, len(before)-maxName):], " \t")
	if len(b) == 0 || b[len(b)-1] == ';' || b[len(b)-1] == ':' || b[len(b)-1] == '\n' && !bytes.HasSuffix(bytes.TrimRight(b, "\r\n"), []byte("\\")) {
		return "", true
	}
	b = bytes.TrimRight(b, space)
	i := len(b)
	for i > 0 && (isAlnum(b[i-1]) || b[i-1] == '_' || b[i-1] == '.' || b[i-1] >= 0x80) {
		i--
	}
	name = string(b[i:])
	if b = bytes.TrimRight(b[:i], space); len(b) == i { // "from.x import"
		if at := strings.IndexByte(name, '.'); at >= 0 && name[:at] == "from" {
			return name[at:], true
		}
		return "", false
	}
	return name, name != "" && bytes.HasSuffix(b, []byte("from")) && (len(b) == 4 || !isWord(b[len(b)-5]))
}

func parentModule(name string) string {
	return name[:max(0, strings.LastIndexByte(name, '.'))]
}

func (l *loader) rust(f File) {
	dir := path.Dir(f.Path)
	in := dir // the folder of the modules it declares
	switch base := path.Base(f.Path); base {
	case "lib.rs", "main.rs", "mod.rs", "build.rs":
	default:
		in = path.Join(dir, strings.TrimSuffix(base, ".rs"))
	}
	for _, m := range rustModule.FindAllSubmatchIndex(f.Data, -1) {
		// Modules for tests are not in the built crate.
		before := bytes.TrimSpace(f.Data[max(0, m[0]-200):m[0]])
		if last := before[bytes.LastIndexByte(before, '\n')+1:]; bytes.Contains(last, []byte("cfg(test)")) || bytes.Contains(last, []byte("cfg(all(test")) {
			continue
		}
		name := string(f.Data[m[2]:m[3]])
		l.load(path.Join(in, name+".rs"), langRust)
		l.load(path.Join(in, name, "mod.rs"), langRust)
	}
	for _, m := range rustFile.FindAllSubmatch(f.Data, -1) {
		l.load(path.Join(dir, string(m[1])), langRust)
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
