package inspect

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Install hooks and the commands in a binding.gyp name the files they run in
// many ways: "node scripts/setup", "npm run setup", "cd scripts && node .".
// The files matter most when they are in a folder such as "scripts", which is
// not inspected otherwise. A runner finds them the way the shell, npm and
// Node.js do.

type runner struct {
	s       *scanner
	files   map[string]File
	bases   map[string]bool              // names of files, with and without extension, and of folders
	folders map[string]bool              //
	scripts map[string]map[string]string // of each folder with a package.json that was asked for
	ran     map[string]bool              // scripts that were followed, by folder and name
	// guess is set for text that may only look like a command. It then does
	// not matter when a file cannot be found.
	guess   bool
	level   int // of the file whose text is followed; 0 for a hook
	matched int // names compared with wildcards
}

func newRunner(s *scanner, files []File) *runner {
	r := &runner{s: s, files: make(map[string]File, len(files)), bases: map[string]bool{}, folders: map[string]bool{"": true},
		scripts: map[string]map[string]string{}, ran: map[string]bool{}}
	for _, f := range files {
		r.files[f.Path] = f
		base := path.Base(f.Path)
		r.bases[base] = true
		r.bases[strings.TrimSuffix(base, path.Ext(base))] = true
		for d, n := f.Path, 0; n < 100; n++ {
			i := strings.LastIndexByte(d, '/')
			if i < 0 || r.folders[d[:i]] {
				break
			}
			d = d[:i]
			r.folders[d] = true
			r.bases[d[strings.LastIndexByte(d, '/')+1:]] = true
		}
	}
	return r
}

// interpreters run a file, or code given as an argument.
var interpreters = map[string]lang{
	"node": langJS, "nodejs": langJS, "bun": langJS, "deno": langJS, "tsx": langJS, "ts-node": langJS, "ts-node-esm": langJS,
	"esno": langJS, "jiti": langJS, "babel-node": langJS, "nodemon": langJS, "electron": langJS, "zx": langJS, "esr": langJS,
	"swc-node": langJS, "sucrase-node": langJS, "coffee": langJS,
	"python": langPy, "python2": langPy, "python3": langPy, "py": langPy, "pythonw": langPy, "pypy": langPy, "pypy3": langPy,
	"sh": langShell, "bash": langShell, "zsh": langShell, "dash": langShell, "ash": langShell, "ksh": langShell, "fish": langShell,
	"pwsh": langShell, "powershell": langShell,
}

// takesValue are options of interpreters followed by a value that is not the
// file to run, though it may be a file that runs before it.
var takesValue = map[string]bool{
	"-r": true, "--require": true, "--import": true, "--loader": true, "--experimental-loader": true, "--env-file": true, "--preload": true,
	"-C": true, "--conditions": true, "--cwd": true, "--config": true, "--tsconfig": true, "-P": true, "--project": true,
	"-W": true, "-X": true, "-O": true, "--stack-size": true, "-executionpolicy": true, "-ep": true, "--import-map": true, "--input-type": true,
}

// wrappers run the command that follows.
var wrappers = map[string]bool{
	"cross-env": true, "cross-env-shell": true, "env": true, "sudo": true, "exec": true, "nohup": true, "time": true, "command": true,
	"npx": true, "bunx": true, "pnpx": true, "dotenv": true, "nice": true, "setsid": true, "builtin": true, "eval": true, "is-ci": true, "is-ci-cli": true,
	"cmd": true, "start": true, "call": true, "source": true, ".": true, "/c": true, "/d": true, "/s": true, "/b": true, "/wait": true,
	"!": true, "if": true, "then": true, "else": true, "elif": true, "do": true, "while": true, "{": true, "@": true, "--": true, "&": true,
}

// quiet are programs that do not run the files they are given.
var quiet = map[string]bool{
	"echo": true, "printf": true, "test": true, "[": true, "[[": true, "exit": true, "true": true, "false": true, ":": true, "set": true, "export": true,
	"cp": true, "mv": true, "rm": true, "ln": true, "mkdir": true, "rmdir": true, "chmod": true, "chown": true, "touch": true, "cat": true, "ls": true,
	"del": true, "copy": true, "move": true, "xcopy": true, "rd": true, "md": true, "ren": true, "type": true, "which": true, "where": true, "exist": true,
	"rimraf": true, "mkdirp": true, "shx": true, "cpx": true, "cpy": true, "ncp": true, "copyfiles": true, "del-cli": true, "make-dir": true,
	"eslint": true, "prettier": true, "standard": true, "tslint": true, "xo": true, "jshint": true, "tsc": true, "babel": true, "swc": true,
	"webpack": true, "rollup": true, "esbuild": true, "tsup": true, "vite": true, "parcel": true, "browserify": true, "uglifyjs": true, "terser": true,
	"git": true, "tar": true, "unzip": true, "zip": true, "sed": true, "awk": true, "grep": true, "node-gyp": true, "gyp": true,
}

var (
	assignment = regexp.MustCompile(`^[A-Za-z_]\w*=`)
	// startFolder is the folder that commands start in, written as a variable.
	startFolder = regexp.MustCompile(`(?i)^(?:\$PWD|\$\{PWD\}|\$INIT_CWD|\$\{INIT_CWD\}|%CD%|%INIT_CWD%|<\(module_root_dir\)|<\(DEPTH\))[/\\]+`)
)

const (
	// installLevels is how far from the hook code counts as part of it: what
	// the hook starts, and what that loads in three steps. What comes after
	// that is often a library, and is judged as one.
	installLevels = 4

	maxDepth   = 20        // of scripts that run others
	maxCommand = 256 << 10 // bytes of a command that are followed
	maxMatched = 10e6      // names compared with wildcards
)

// lost records that a command runs something that could not be found. Code in
// folders that are not inspected otherwise then is, as it may be that.
func (r *runner) lost() {
	if !r.guess {
		r.s.lost = true
	}
}

// line follows a command line that runs in dir.
func (r *runner) line(cmd, dir string, depth int) {
	if depth > maxDepth {
		r.lost()
		return
	}
	if len(cmd) > maxCommand {
		r.lost()
		cmd = cmd[:maxCommand]
	}
	for _, words := range splitCommands(cmd, 0) {
		if r.s.expired() {
			return
		}
		dir = r.command(words, dir, depth)
	}
}

func toolName(w string) string {
	w = strings.ToLower(w[strings.LastIndexAny(w, `/\`)+1:])
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		if len(w) > len(ext) {
			w = strings.TrimSuffix(w, ext)
		}
	}
	return w
}

// interpreter returns the language that a program runs.
func interpreter(w string) (lang, bool) {
	name := toolName(w)
	if l, ok := interpreters[name]; ok {
		return l, true
	}
	if v, ok := strings.CutPrefix(name, "python"); ok && strings.Trim(v, "0123456789.") == "" {
		return langPy, true
	}
	return langNone, false
}

// command follows one command and returns the folder for the next one.
func (r *runner) command(words []string, dir string, depth int) string {
	if depth > maxDepth {
		r.lost()
		return dir
	}
	for len(words) > 0 && (words[0] == "" || assignment.MatchString(words[0]) || wrappers[words[0]] || wrappers[toolName(words[0])]) {
		words = words[1:]
	}
	if len(words) == 0 {
		return dir
	}
	if strings.ContainsAny(words[0], " \t\n") {
		r.line(words[0], dir, depth+1) // cmd /c "node x.js"
	}
	switch name := toolName(words[0]); {
	case name == "cd" || name == "pushd" || name == "chdir":
		for _, w := range words[1:] {
			if strings.HasPrefix(w, "-") || strings.EqualFold(w, "/d") {
				continue
			}
			if p, ok := r.path(w, dir); ok {
				return p
			}
			break
		}
		return dir
	case quiet[name]:
		return dir
	}
	r.run(words[0], dir, langNone)
	for i, w := range words {
		if l, ok := interpreter(w); ok {
			if r.interpret(l, words[i:], dir, depth) {
				break
			}
			continue
		}
		switch name := toolName(w); name {
		case "npm", "pnpm", "yarn", "cnpm", "bun":
			r.manager(name, words[i+1:], dir, depth)
			return dir
		case "run-s", "run-p", "npm-run-all", "npm-run-all2", "run-script-os":
			for _, n := range words[i+1:] {
				if !strings.HasPrefix(n, "-") {
					r.script(n, dir, depth)
				}
			}
			return dir
		}
		if n, ok := strings.CutPrefix(w, "npm:"); ok { // concurrently npm:build
			r.script(n, dir, depth)
			continue
		}
		if i > 0 && strings.ContainsAny(w, " \t\n") {
			r.line(w, dir, depth+1) // concurrently "node a" "node b"
			continue
		}
		if i > 0 && strings.ContainsAny(w, "./") {
			guess := r.guess
			r.guess = true
			r.run(w, dir, langNone)
			r.guess = guess
		}
	}
	return dir
}

// interpret follows the arguments of an interpreter. It returns whether it
// knows what runs.
func (r *runner) interpret(l lang, words []string, dir string, depth int) bool {
	tool := toolName(words[0])
	named := false // something names a file
	for i := 1; i < len(words); i++ {
		w := words[i]
		if w == "" || strings.ContainsAny(w[:1], "<>") && len(w) < 3 {
			continue
		}
		if w[0] != '-' || w == "-" {
			if (tool == "bun" || tool == "deno") && slices.Contains([]string{"run", "x", "task", "install", "i", "add", "test", "exec"}, w) {
				r.manager(tool, words[1:], dir, depth)
				named = false
				if w != "run" {
					return true
				}
				continue
			}
			if tool == "bun" && r.scriptsOf(dir)[w] != "" {
				r.script(w, dir, depth)
				return true
			}
			named = true
			guess := r.guess
			r.guess = guess || i+1 < len(words)
			ok := r.run(w, dir, l)
			r.guess = guess
			if ok {
				return true
			}
			continue
		}
		name, value, joined := strings.Cut(w, "=")
		next := func() string {
			if !joined {
				value = ""
				if i++; i < len(words) {
					value = words[i]
				}
			}
			return value
		}
		short := strings.HasPrefix(name, "-") && !strings.HasPrefix(name, "--")
		switch {
		case l == langJS && (name == "--eval" || name == "--print" || short && len(name) <= 4 && strings.Trim(name, "-pe") == ""),
			l == langPy && short && strings.HasSuffix(name, "c") && len(name) <= 4:
			r.code([]byte(next()), dir)
			return true
		case l == langShell && (short && len(name) <= 5 && strings.HasSuffix(name, "c") || strings.EqualFold(name, "-command")):
			r.line(next(), dir, depth+1)
			return true
		case l == langPy && name == "-m":
			mod := strings.ReplaceAll(next(), ".", "/")
			for _, p := range []string{mod + ".py", mod + "/__main__.py", mod + "/__init__.py"} {
				r.mark(path.Join(dir, p), l)
			}
			return true
		case takesValue[name] || takesValue[strings.ToLower(name)]:
			if v := next(); strings.ContainsAny(v, "./") {
				r.run(v, dir, l)
			}
		}
	}
	if named {
		r.lost()
	}
	return named
}

// manager follows a command of npm or a program like it.
func (r *runner) manager(tool string, words []string, dir string, depth int) {
	var args []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		if !strings.HasPrefix(w, "-") {
			args = append(args, w)
			continue
		}
		name, value, joined := strings.Cut(w, "=")
		switch name {
		case "--prefix", "-C", "--dir", "--cwd":
			if !joined && i+1 < len(words) {
				i++
				value = words[i]
			}
			p, ok := r.path(value, dir)
			if !ok {
				return
			}
			dir = p
		case "-w", "--workspace", "--filter", "-F":
			r.lost()
			return
		}
	}
	if len(args) == 0 {
		if tool == "yarn" && dir != "" {
			args = []string{"install"}
		} else {
			return
		}
	}
	switch args[0] {
	case "run", "run-script", "rum", "urn", "task":
		if len(args) > 1 {
			r.script(args[1], dir, depth)
		}
	case "start", "test", "stop", "restart", "t", "tst":
		name := args[0]
		if name == "t" || name == "tst" {
			name = "test"
		}
		r.script(name, dir, depth)
	case "exec", "x", "dlx":
		r.command(args[1:], dir, depth+1)
	case "install", "i", "ci", "add", "link", "rebuild":
		// npm also runs the scripts of a package in another folder.
		folders := []string{dir}
		for _, a := range args[1:] {
			a = strings.TrimPrefix(a, "file:")
			if strings.HasPrefix(a, ".") || r.folders[path.Join(dir, a)] {
				if p, ok := r.path(a, dir); ok {
					folders = append(folders, p)
				}
			}
		}
		for _, d := range folders {
			if d == "" {
				continue // it runs already
			}
			for _, hook := range []string{"install", "prepare"} {
				if s := r.scriptsOf(d); s[hook] != "" || s["pre"+hook] != "" || s["post"+hook] != "" {
					r.script(hook, d, depth)
				}
			}
		}
	default:
		if tool != "npm" && tool != "cnpm" && r.scriptsOf(dir)[args[0]] != "" {
			r.script(args[0], dir, depth)
		}
	}
}

// scriptsOf returns the scripts in the package.json of a folder.
func (r *runner) scriptsOf(dir string) map[string]string {
	m, ok := r.scripts[dir]
	if ok {
		return m
	}
	m = map[string]string{}
	r.scripts[dir] = m
	var fields map[string]json.RawMessage
	var scripts map[string]any
	if json.Unmarshal(trimBOM(r.files[path.Join(dir, "package.json")].Data), &fields) != nil || json.Unmarshal(fields["scripts"], &scripts) != nil {
		return m
	}
	for n, v := range scripts {
		if s, ok := v.(string); ok {
			m[n] = s
		}
	}
	return m
}

// script follows a script of a package.json, by name. A "*" stands for
// anything, for the programs that run several.
func (r *runner) script(name, dir string, depth int) {
	scripts := r.scriptsOf(dir)
	names := []string{"pre" + name, name, "post" + name}
	if before, _, ok := strings.Cut(name, "*"); ok {
		names = nil
		if r.matched += len(scripts); r.matched > maxMatched {
			r.lost()
			return
		}
		for n := range scripts {
			if strings.HasPrefix(n, before) {
				names = append(names, n)
			}
		}
		slices.Sort(names)
	}
	found := false
	for _, n := range names {
		cmd, ok := scripts[n]
		if !ok {
			continue
		}
		found = true
		if key := dir + "\x00" + n; !r.ran[key] {
			r.ran[key] = true
			if !r.guess {
				r.s.commandRules(path.Join(dir, "package.json")+" ("+n+")", cmd, 0)
			}
			r.line(cmd, dir, depth+1)
		}
	}
	if !found {
		r.lost()
	}
}

// path returns the path in the package of a file or folder that a command in
// dir names. It fails for paths that hold variables.
func (r *runner) path(w, dir string) (string, bool) {
	w = strings.TrimLeft(w, "<")
	if loc := startFolder.FindStringIndex(w); loc != nil {
		w, dir = w[loc[1]:], ""
	}
	if strings.ContainsAny(w, "$%") || strings.Contains(w, "<(") || strings.Contains(w, ">(") {
		r.lost()
		return "", false
	}
	if strings.HasPrefix(w, "/") || strings.HasPrefix(w, "~") {
		return "", false // not in the package
	}
	p := path.Join(dir, w)
	if p == "." {
		p = ""
	}
	return p, p != ".." && !strings.HasPrefix(p, "../")
}

// run marks the file that a word of a command names as one that runs at
// install time. It returns whether there is one.
func (r *runner) run(w, dir string, l lang) bool {
	if len(w) > maxName {
		return false
	}
	for _, w := range []string{w, strings.ReplaceAll(w, `\`, "/"), strings.ReplaceAll(w, `\`, "")} {
		p, ok := r.path(w, dir)
		if !ok {
			return false
		}
		if strings.ContainsAny(w, "*?") {
			return r.wildcard(p, l)
		}
		if f := r.find(p, l); f != "" {
			r.mark(f, l)
			return true
		}
		if !strings.Contains(w, `\`) {
			break
		}
	}
	if l == langNone && !strings.Contains(w, "node_modules/") && (strings.HasPrefix(w, "./") || strings.HasPrefix(w, "../")) {
		r.lost()
	}
	return false
}

func (r *runner) wildcard(p string, l lang) bool {
	if r.matched += len(r.files); r.matched > maxMatched {
		r.lost()
		return false
	}
	found := false
	for name := range r.files {
		if ok, _ := path.Match(p, name); ok {
			r.mark(name, l)
			found = true
		}
	}
	return found
}

// find returns the file that p names, as Node.js looks for it: the file, one
// with an extension, or the main file of a folder. It returns "" when there
// is none.
func (r *runner) find(p string, l lang) string {
	if p != "" && !r.bases[path.Base(p)] {
		return ""
	}
	file := func(p string) string {
		if _, ok := r.files[p]; ok && p != "" {
			return p
		}
		if p == "" || l == langShell {
			return ""
		}
		exts := []string{".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".tsx", ".jsx", ".py", ".sh"}
		if l == langPy {
			exts = []string{".py"}
		}
		for _, ext := range exts {
			if _, ok := r.files[p+ext]; ok {
				return p + ext
			}
		}
		return ""
	}
	if f := file(p); f != "" {
		return f
	}
	if !r.folders[p] {
		return ""
	}
	if l == langPy {
		return file(path.Join(p, "__main__"))
	}
	var pkg map[string]json.RawMessage
	if json.Unmarshal(trimBOM(r.files[path.Join(p, "package.json")].Data), &pkg) == nil {
		var main string
		if json.Unmarshal(pkg["main"], &main) == nil && len(main) < maxName {
			m := path.Join(p, main)
			if f := file(m); f != "" {
				return f
			}
			if f := file(path.Join(m, "index")); f != "" {
				return f
			}
		}
	}
	return file(path.Join(p, "index"))
}

// mark records that a file runs at install time, as code of language l when
// its name does not say.
func (r *runner) mark(p string, l lang) {
	f, ok := r.files[p]
	if !ok || r.s.installFiles[p] > 0 {
		return
	}
	if known := langOf(p); known == langNone {
		switch ext := path.Ext(p); {
		case l == langNone && bytes.HasPrefix(f.Data, []byte("#!")):
			line, _, _ := bytes.Cut(f.Data, []byte("\n"))
			for _, w := range strings.FieldsFunc(string(line[2:]), func(c rune) bool { return c == ' ' || c == '/' || c == '\r' }) {
				if i, ok := interpreter(w); ok {
					l = i
				}
			}
		case ext == ".json" || ext == ".node" || ext == ".wasm":
			return
		}
		if l == langNone {
			return
		}
		r.s.runsAs[p] = l
	} else if l != langNone && l != known {
		r.s.runsAs[p] = l // whatever its name says
	}
	r.s.installFiles[p] = r.level + 1
	r.s.queue = append(r.s.queue, p)
}

// code follows the files that code in dir loads or starts.
func (r *runner) code(data []byte, dir string) {
	guess := r.guess
	r.guess = true
	defer func() { r.guess = guess }()
	ref := func(p string) {
		if len(p) > maxName || !r.bases[path.Base(p)] {
			return
		}
		// Relative to the file, or to the root, as in
		// path.join(__dirname, "x/y.js") and exec("node x/y.js").
		for _, d := range []string{dir, ""} {
			if q := path.Join(d, p); q != ".." && !strings.HasPrefix(q, "../") {
				if f := r.find(q, langNone); f != "" && langOf(f) != langNone {
					r.mark(f, langNone)
					return
				}
			}
			if strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") {
				return
			}
		}
	}
	r.strings(data, func(parts [][]byte) {
		for _, p := range parts {
			if bytes.ContainsAny(p, "/.") { // else a word, not a path
				ref(string(p))
			}
		}
		// Strings that are put together to a path, as in
		// path.join(__dirname, "scripts", "setup.js").
		if len(parts) > 1 {
			ref(path.Clean(string(bytes.Join(parts, []byte("/")))))
		}
	})
	r.commands(data, func(cmd string) {
		r.line(cmd, "", 1)
		if dir != "" {
			r.line(cmd, dir, 1)
		}
	})
}

// Bytes in the names of files, and those a command in a text can follow.
var pathByte, beforeCommand = func() (p, b [256]bool) {
	for c := range 256 {
		p[c] = isAlnum(byte(c)) || strings.IndexByte("_@./-", byte(c)) >= 0
		b[c] = strings.IndexByte(" \t\r\n\f;&|(\"'`", byte(c)) >= 0
	}
	return p, b
}()

func isQuote(c byte) bool { return c == '"' || c == '\'' || c == '`' }

// strings calls fn with the strings in a text that may be paths. Those with
// only commas between them come together.
func (r *runner) strings(data []byte, fn func(parts [][]byte)) {
	var parts [][]byte
	for i := 0; i < len(data); i++ {
		if !isQuote(data[i]) {
			continue
		}
		start := i + 1
		for i = start; i < len(data) && pathByte[data[i]]; i++ {
		}
		if i == start || i == len(data) || data[i] != data[start-1] {
			i-- // it may start another string
			if len(parts) > 0 {
				fn(parts)
				parts = parts[:0]
			}
			continue
		}
		if parts = append(parts, data[start:i]); len(parts) < 50 {
			next, comma := i+1, false
			for next < len(data) && (data[next] <= ' ' || data[next] == ',' && !comma) {
				comma = comma || data[next] == ','
				next++
			}
			if comma && next < len(data) && isQuote(data[next]) {
				i = next - 1
				if next+1 < len(data) && pathByte[data[next+1]] {
					continue
				}
			}
		}
		if r.s.expired() {
			return
		}
		fn(parts)
		parts = parts[:0]
	}
	if len(parts) > 0 {
		fn(parts)
	}
}

// inText are the programs whose commands are looked for in code.
var inText = map[string]bool{
	"node": true, "nodejs": true, "bun": true, "deno": true, "tsx": true, "ts-node": true, "sh": true, "bash": true, "zsh": true,
	"python": true, "python3": true, "py": true, "npm": true, "pnpm": true, "yarn": true, "npx": true,
}

// commands calls fn with what may be a command in a text, up to a quote or
// the end of the line.
func (r *runner) commands(data []byte, fn func(string)) {
	for i := 0; i < len(data); i++ {
		if i > 0 && !beforeCommand[data[i-1]] || data[i] < 'b' || data[i] > 'z' {
			continue
		}
		end := i
		for end < len(data) && end-i < 8 && (isAlnum(data[end]) || data[end] == '-') {
			end++
		}
		if end == len(data) || data[end] != ' ' && data[end] != '\t' || !inText[string(data[i:end])] {
			continue
		}
		start := i
		for i = end; i < len(data) && data[i] != '\n' && !isQuote(data[i]); i++ {
		}
		if r.s.expired() {
			return
		}
		fn(string(data[start:i]))
	}
}

// follow goes through the files that run at install time, and those they load
// or start: malware often keeps the hook itself innocent-looking and does the
// work in a file it spawns.
func (r *runner) follow() {
	s := r.s
	for len(s.queue) > 0 && !s.expired() {
		p := s.queue[0]
		s.queue = s.queue[1:]
		dir := path.Dir(p)
		if dir == "." {
			dir = ""
		}
		r.level = s.installFiles[p]
		r.code(r.files[p].Data, dir)
	}
}

// splitCommands splits a command line into its commands and their words.
func splitCommands(s string, depth int) [][]string {
	var out [][]string
	var words []string
	var word []byte
	in := false // in a word
	endWord := func() {
		if in {
			words = append(words, string(word))
		}
		word, in = word[:0], false
	}
	end := func() {
		endWord()
		if len(words) > 0 {
			out = append(out, words)
		}
		words = nil
	}
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '\'' && c != '\'':
			word = append(word, c)
		case quote != 0 && c == quote:
			quote = 0
		case c == '\\' && i+1 < len(s) && strings.IndexByte("\"'\\$`\n &|;()", s[i+1]) >= 0:
			if i++; s[i] != '\n' {
				word, in = append(word, s[i]), true
			}
		case quote == '"' && c != '`' && !strings.HasPrefix(s[i:], "$("):
			word = append(word, c)
		case c == '"' || c == '\'':
			quote, in = c, true
		case c == ' ' || c == '\t':
			endWord()
		case c == '&' && i > 0 && s[i-1] == '>': // 2>&1
			word = append(word, c)
		case c == '(' && i > 0 && s[i-1] == '<': // <(name) in a GYP file
			for ; i < len(s) && s[i] != ')'; i++ {
				word = append(word, s[i])
			}
			word, in = append(word, ')'), true
		case c == '$' && i+1 < len(s) && s[i+1] == '(':
			if quote != 0 {
				// The command in it, and the string around it: "$(pwd)/x.js".
				depth := 0
				k := i + 1
				for ; k < len(s); k++ {
					if s[k] == '(' {
						depth++
					} else if s[k] == ')' {
						if depth--; depth == 0 {
							break
						}
					}
				}
				if sub := strings.TrimSpace(s[min(i+2, k):k]); sub == "pwd" {
					word = append(word, "$PWD"...)
				} else {
					word = append(word, '$')
					if sub != "" && depth < maxDepth {
						out = append(out, splitCommands(sub, depth+1)...)
					}
				}
				i = k
				continue
			}
			if strings.HasPrefix(s[i:], "$(pwd)") {
				word, in = append(word, "$PWD"...), true
				i += len("$(pwd)") - 1
				continue
			}
			end()
			i++
		case c == '`' && quote != 0:
			word = append(word, '$')
		case strings.IndexByte(";&|()\n\r`", c) >= 0:
			end()
		default:
			word, in = append(word, c), true
		}
	}
	end()
	return out
}
