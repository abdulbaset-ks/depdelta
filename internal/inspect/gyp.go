package inspect

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// npm builds a package with node-gyp at install time when the package has
// a binding.gyp at its root, even with no install script in package.json.
// binding.gyp is a GYP file, and its command expansions, '<!(cmd)',
// '<!@(cmd)' and the same with a name before the parenthesis, run cmd while
// the build is configured: install-time code that a look at the "scripts"
// field misses. The .gyp and .gypi files it includes or depends on are
// loaded the same way.

// isGypFile reports a GYP build file.
func isGypFile(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	return ext == ".gyp" || ext == ".gypi"
}

// maxGypCommands is far more than any build has.
const maxGypCommands = 1000

// nativeBuild records a root binding.gyp, the commands of the package's GYP
// files, and the files they run, which become install-time files. GYP files
// are only read when the root binding.gyp exists: without it npm builds
// nothing.
func (s *scanner) nativeBuild(files []File, r *runner) {
	if f, ok := r.files["binding.gyp"]; !ok || isBinary(f.Data) {
		return
	}
	var queue []File
	for _, f := range files {
		if isGypFile(f.Path) {
			queue = append(queue, f)
		}
	}
	seen := map[string]bool{}
	commands := 0
	for len(queue) > 0 && !s.expired() {
		f := queue[0]
		queue = queue[1:]
		if seen[f.Path] || isBinary(f.Data) {
			continue
		}
		seen[f.Path] = true
		if cutShort(f) {
			s.missFile(f)
		}
		if f.Path == "binding.gyp" {
			s.meta(RuleNativeBuild, f.Path, "binding.gyp")
		}
		dir := path.Dir(f.Path)
		if dir == "." {
			dir = ""
		}
		if s.installFiles[f.Path] == 0 {
			s.installFiles[f.Path] = 1 // scripts it names run at install time too
			s.queue = append(s.queue, f.Path)
		}
		g := readGyp(string(f.Data))
		if g.code {
			s.miss("%s holds code, not only settings, and that was not inspected", f.Path)
		}
		for _, name := range g.includes { // of any name
			if in, ok := r.files[path.Join(dir, name)]; ok {
				queue = append(queue, in)
			}
		}
		lines := newLineIndex(f.Data)
		done := map[string]bool{}
		for _, c := range g.commands() {
			if s.expired() {
				return
			}
			if done[c.name+"("+c.cmd] {
				continue
			}
			done[c.name+"("+c.cmd] = true
			if commands++; commands > maxGypCommands {
				s.miss("%s holds too many commands", f.Path)
				return
			}
			line, _ := lines.at(c.off)
			s.gypCommand(f.Path, dir, line, c, r)
		}
	}
}

// gypCommand looks at one command that runs while the build of a package in
// dir is configured.
func (s *scanner) gypCommand(file, dir string, line int, c gypCommand, r *runner) {
	cmd := c.cmd
	if c.name == "pymod_do_main" {
		// gyp imports the module from the build file's folder and calls its
		// DoMain.
		mod := strings.Fields(cmd)
		if len(mod) == 0 {
			return
		}
		name := strings.ReplaceAll(mod[0], ".", "/")
		r.mark(path.Join(dir, name+".py"), langPy)
		r.mark(path.Join(dir, name, "__init__.py"), langPy)
		s.findings = append(s.findings,
			Finding{Rule: RuleGypCommand, File: file, Line: line, Snippet: shorten("pymod_do_main " + cmd), InstallTime: true},
			Finding{Rule: RuleInstallHook, File: file, Line: line, Snippet: "runs at install: " + shorten("python module "+mod[0]), InstallTime: true})
		return
	}
	s.findings = append(s.findings, Finding{Rule: RuleGypCommand, File: file, Line: line, Snippet: shorten(cmd), InstallTime: true})
	kind := gypKind(cmd)
	if kind == gypQuery {
		return
	}
	// It runs a program of its own: an install hook in all but name.
	s.findings = append(s.findings, Finding{Rule: RuleInstallHook, File: file, Line: line, Snippet: "runs at install: " + shorten(cmd), InstallTime: true})
	if kind == gypShell {
		s.add(Finding{Rule: RuleExec, File: file, Line: line, Snippet: shorten(cmd), InstallTime: true})
	}
	s.commandRules(file+" (command)", cmd, line)
	// Commands run in the folder of the .gyp file; a .gypi runs in the
	// folder of the file that includes it.
	if dir != "" {
		guess := r.guess
		r.guess = true
		r.line(cmd, "", 0)
		r.guess = guess
	}
	r.line(cmd, dir, 0)
}

type gypCommand struct {
	name string // the command name between '!' and '(', if any
	cmd  string
	off  int
}

// gypExpansion finds the start of a command expansion: '<!(', '<!@(',
// with an optional name before the parenthesis ('<!pymod_do_main('), in
// any of GYP's three phases ('<', '>' and '^').
var gypExpansion = regexp.MustCompile(`[<>^]!@?([-A-Za-z0-9_.]*)\(`)

// gypString is a string of a GYP file, with what quotes and escapes stand for.
type gypString struct {
	text string
	off  int
}

// gypFile is what matters of a GYP file.
type gypFile struct {
	strings  []gypString
	actions  []gypCommand // the commands of "action" lists
	includes []string
	code     bool // it holds more than data
}

// readGyp reads a GYP file, which is a Python expression: dictionaries,
// lists, and strings, in which neighbors are joined.
func readGyp(text string) gypFile {
	var g gypFile
	var last []byte    // the last string, and its neighbors
	from := 0          // where it starts
	joining := false   // nothing but space came after it
	key := ""          // the string before the last ":"
	list := ""         // the key of the list that i is in, if it is of interest
	depth := 0         // of brackets in that list
	var words []string // its strings
	at := 0
	quoteAt := func(i int) bool { return i < len(text) && (text[i] == '"' || text[i] == '\'') }
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '#':
			for i < len(text) && text[i] != '\n' && text[i] != '\r' {
				i++
			}
			continue
		case quoteAt(i):
			if !joining {
				last, from = last[:0], i
			}
			joining = true
			last, i = pyString(last, text, i)
			continue
		case c <= ' ' || c == '\\', strings.IndexByte("rRuUbB", c) >= 0 && quoteAt(i+1), c == '+' && joining:
			i++
			continue
		}
		if joining {
			joining = false
			g.strings = append(g.strings, gypString{string(last), from})
			if list != "" {
				words = append(words, string(last))
			}
		}
		switch {
		case c == ':':
			key = strings.TrimRight(string(last), "+?=/%!") // merged into a list of another file
		case c == '[':
			if list != "" {
				depth++
			} else if key == "action" || key == "includes" {
				list, depth, words, at = key, 1, nil, i
			}
			key = ""
		case c == ']' && list != "":
			if depth--; depth == 0 {
				if list == "action" && len(words) > 0 {
					g.actions = append(g.actions, gypCommand{cmd: gypQuote(words), off: at})
				} else if list == "includes" {
					g.includes = append(g.includes, words...)
				}
				list = ""
			}
		case c == ',' || c == '{' || c == '}' || c == ']':
			key = ""
		case isNameByte(c):
			start := i
			for i < len(text) && isNameByte(text[i]) {
				i++
			}
			switch w := text[start:i]; w {
			case "True", "False", "None":
			default:
				number := c >= '0' && c <= '9' && strings.Trim(w, "0123456789abcdefABCDEFxX") == ""
				g.code = g.code || !number
			}
			continue
		case strings.IndexByte("()-+.", c) >= 0:
		default:
			g.code = true
		}
		i++
	}
	if joining {
		g.strings = append(g.strings, gypString{string(last), from})
	}
	return g
}

// pyString adds the Python string that starts at i to b, and returns where
// it ends.
func pyString(b []byte, text string, i int) ([]byte, int) {
	quote := text[i : i+1]
	if strings.HasPrefix(text[i:], quote+quote+quote) {
		quote += quote + quote
	}
	raw := i > 0 && text[i-1]|0x20 == 'r'
	for i += len(quote); i < len(text); {
		if strings.HasPrefix(text[i:], quote) {
			return b, i + len(quote)
		}
		if text[i] == '\n' && len(quote) == 1 {
			break // not valid
		}
		if text[i] != '\\' || raw || i+1 == len(text) {
			b = append(b, text[i])
			i++
			continue
		}
		c := text[i+1]
		i += 2
		number := func(digits, base int) {
			end := i
			for end < len(text) && end < i+digits && strings.IndexByte("0123456789abcdefABCDEF"[:map[int]int{8: 8, 16: 22}[base]], text[end]) >= 0 {
				end++
			}
			n, _ := strconv.ParseUint(text[i:end], base, 32)
			b = utf8.AppendRune(b, rune(n))
			i = end
		}
		switch {
		case c == '\n':
		case c == '\r':
			if i < len(text) && text[i] == '\n' {
				i++
			}
		case c == 'n':
			b = append(b, '\n')
		case c == 't':
			b = append(b, '\t')
		case c == 'r':
			b = append(b, '\r')
		case c == 'x':
			number(2, 16)
		case c == 'u':
			number(4, 16)
		case c == 'U':
			number(8, 16)
		case c >= '0' && c <= '7':
			i--
			number(3, 8)
		case strings.IndexByte("\\'\"", c) >= 0:
			b = append(b, c)
		default:
			b = append(b, '\\', c)
		}
	}
	return b, i
}

// gypCommands finds the commands of the command expansions in the strings of
// a GYP file, up to the bracket that closes them.
func gypCommands(text string) []gypCommand { return readGyp(text).commands() }

func (g gypFile) commands() []gypCommand {
	var out []gypCommand
	for _, s := range g.strings {
		next := 0
		for _, m := range gypExpansion.FindAllStringSubmatchIndex(s.text, -1) {
			start := m[1] - 1 // the '('
			if start < next {
				continue // inside the previous command
			}
			depth, k := 0, start
			for ; k < len(s.text); k++ {
				if s.text[k] == '(' {
					depth++
				} else if s.text[k] == ')' {
					if depth--; depth == 0 {
						break
					}
				}
			}
			if cmd := strings.TrimSpace(s.text[start+1 : k]); cmd != "" {
				out = append(out, gypCommand{name: s.text[m[2]:m[3]], cmd: gypArgv(cmd), off: s.off})
			}
			next = k
		}
	}
	return append(out, g.actions...)
}

// gypArgv turns a command given as a list, '<!(["node", "x.js"])', which
// gyp runs without a shell, into a command line.
func gypArgv(cmd string) string {
	if !strings.HasPrefix(cmd, "[") || !strings.HasSuffix(cmd, "]") {
		return cmd
	}
	var words []string
	for _, w := range readGyp(cmd[1 : len(cmd)-1]).strings {
		words = append(words, w.text)
	}
	return gypQuote(words)
}

// gypQuote makes a command line of words.
func gypQuote(words []string) string {
	var out []string
	for _, w := range words {
		if w == "" || strings.ContainsAny(w, " \t\n\"\\;&|()`$") && !strings.HasPrefix(w, "<") && !strings.HasPrefix(w, ">") {
			w = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
		}
		out = append(out, w)
	}
	return strings.Join(out, " ")
}

type gypCommandKind int

const (
	// gypQuery asks a build tool or the package's dependencies for a value:
	// pkg-config, or node -p "require('node-addon-api').include".
	gypQuery gypCommandKind = iota
	// gypScript runs a script file of the package, or Node code that does
	// more than look up a dependency.
	gypScript
	// gypShell starts a shell, chains commands or uses the network.
	gypShell
)

var (
	gypShellCmd = regexp.MustCompile(`(?i)(?:^|[\s;&|(])(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|curl|wget|nc|ncat|certutil|bitsadmin)(?:\s|$)`)
	gypChain    = regexp.MustCompile("[;`]|&&|\\|\\||\\$\\(")
	// gypTextTool is a program that only queries the system or reshapes
	// text, as in "pkg-config --cflags-only-I x | sed s/-I//g".
	gypTextTool = regexp.MustCompile(`^(?:pkg-config|sed|tr|cut|grep|egrep|head|tail|awk|echo|printf|sort|uniq|xcode-select|uname)(?:\s|$)`)
	// gypRedirect writes a file; "2>/dev/null" and "2>&1" do not.
	gypRedirect   = regexp.MustCompile(`>`)
	gypQuiet      = regexp.MustCompile(`\d?>\s*(?:/dev/null|&\d)`)
	gypNodeCode   = regexp.MustCompile(`^node(?:\.exe)?\s+(?:-p|-e|--print|--eval|-pe)\s+(.*)$`)
	gypRelRequire = regexp.MustCompile(`require\(\s*['"]\.{1,2}/[^'"]*['"]`)
	gypRelJSON    = regexp.MustCompile(`require\(\s*['"]\.{1,2}/[^'"]*\.json['"]`)
	gypRisky      = regexp.MustCompile(`child_process|\bexec|\bspawn|\bhttps?\b|\bnet\b|\bfs\b|\beval\b|Function|Buffer|process\.env|fetch\(|;`)
)

// gypKind sorts a command by what it runs. Native modules routinely ask
// node for a dependency's include folder; that is not a reason to alarm.
func gypKind(cmd string) gypCommandKind {
	if gypShellCmd.MatchString(cmd) {
		return gypShell
	}
	if m := gypNodeCode.FindStringSubmatch(cmd); m != nil {
		code := m[1]
		if gypRisky.MatchString(code) || (gypRelRequire.MatchString(code) && !gypRelJSON.MatchString(code)) {
			return gypScript
		}
		return gypQuery
	}
	if gypChain.MatchString(cmd) {
		return gypShell
	}
	if strings.Contains(cmd, "|") {
		if gypPipedQuery(cmd) {
			return gypQuery
		}
		return gypShell
	}
	for _, words := range splitCommands(cmd, 0) {
		for i, w := range words[:len(words)-1] {
			if _, ok := interpreter(w); ok && slices.ContainsFunc(words[i+1:], func(w string) bool { return !strings.HasPrefix(w, "-") }) {
				return gypScript
			}
		}
		if strings.HasPrefix(words[0], "./") || strings.HasPrefix(words[0], "../") {
			return gypScript
		}
	}
	return gypQuery
}

// gypPipedQuery reports a pipeline whose every stage only queries the
// system or reshapes text: a lookup like any other.
func gypPipedQuery(cmd string) bool {
	for _, stage := range strings.Split(cmd, "|") {
		stage = strings.TrimSpace(stage)
		if m := gypNodeCode.FindStringSubmatch(stage); m != nil {
			if gypRisky.MatchString(m[1]) || gypRelRequire.MatchString(m[1]) {
				return false
			}
			continue
		}
		if !gypTextTool.MatchString(stage) || strings.Contains(stage, "system") || strings.Contains(stage, "getline") ||
			gypRedirect.MatchString(gypQuiet.ReplaceAllString(stage, "")) {
			return false
		}
	}
	return true
}

// nativeChanges judges binding.gyp and the GYP files it loads across an upgrade: a binding.gyp that
// appears in a package that had none starts running a build at install
// time, and a command expansion that runs a script or a shell command and
// is new in this release is install-time code worth a look. Expansions the
// previous version already had, and new ones that only look up a value
// (node -p "require('node-addon-api').include"), are not.
func nativeChanges(old, new []Finding) signal {
	oldManifest, oldNative := false, false
	oldCmds := map[string]bool{}
	for _, x := range old {
		switch {
		case x.Rule == RuleVersion:
			oldManifest = true
		case x.Rule == RuleNativeBuild:
			oldNative = true
		case x.Rule == RuleInstallHook && isGypFile(x.File):
			oldCmds[x.Snippet] = true
		}
	}
	var g signal
	if !oldManifest {
		return g
	}
	var cmds []Finding
	for _, x := range new {
		switch {
		case x.Rule == RuleNativeBuild && !oldNative:
			g.level = Suspicious
			g.reasons = append(g.reasons, "starts building native code at install time: binding.gyp is new in this release")
			g.findings = append(g.findings, Finding{Rule: RuleNativeBuild, File: x.File, Snippet: "new binding.gyp: npm runs node-gyp on install, with or without an install script", InstallTime: true})
		case x.Rule == RuleInstallHook && isGypFile(x.File) && !oldCmds[x.Snippet]:
			cmds = append(cmds, x)
		}
	}
	if len(cmds) > 0 {
		g.level = Suspicious
		g.reasons = append(g.reasons, "binding.gyp runs a new command at install time")
		g.findings = append(g.findings, cmds...)
	}
	return g
}

// gypUnescape undoes the quoting of a command written inside a GYP string.
func gypUnescape(s string) string {
	return strings.NewReplacer(`\'`, `'`, `\"`, `"`, `\\`, `\`).Replace(s)
}
