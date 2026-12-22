package inspect

import (
	"path"
	"regexp"
	"strings"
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

// nativeBuild records a root binding.gyp, the command expansions of the
// package's GYP files, and the files they run, which become install-time
// files. GYP files are only read when the root binding.gyp exists: without
// it npm builds nothing.
func (s *scanner) nativeBuild(files []File) {
	root := false
	for _, f := range files {
		root = root || (f.Path == "binding.gyp" && !isBinary(f.Data))
	}
	if !root {
		return
	}
	for _, f := range files {
		if !isGypFile(f.Path) || isBinary(f.Data) {
			continue
		}
		if cutShort(f) {
			s.missFile(f)
		}
		if f.Path == "binding.gyp" {
			s.meta(RuleNativeBuild, f.Path, "binding.gyp")
		}
		s.installFiles[f.Path] = true // scripts it names run at install time too
		dir := path.Dir(f.Path)
		lines := newLineIndex(f.Data)
		for _, c := range gypCommands(string(f.Data)) {
			line, _ := lines.at(c.off)
			cmd := gypArgv(gypUnescape(c.cmd))
			if c.name == "pymod_do_main" {
				// gyp imports the module from the build file's folder and
				// calls its DoMain.
				mod := strings.Fields(cmd)
				if len(mod) == 0 {
					continue
				}
				name := strings.ReplaceAll(mod[0], ".", "/")
				s.installFiles[path.Join(dir, name+".py")] = true
				s.installFiles[path.Join(dir, name, "__init__.py")] = true
				s.findings = append(s.findings,
					Finding{Rule: RuleGypCommand, File: f.Path, Line: line, Snippet: shorten("pymod_do_main " + cmd), InstallTime: true},
					Finding{Rule: RuleInstallHook, File: f.Path, Line: line, Snippet: "runs at install: " + shorten("python module "+mod[0]), InstallTime: true})
				continue
			}
			s.findings = append(s.findings, Finding{Rule: RuleGypCommand, File: f.Path, Line: line, Snippet: shorten(cmd), InstallTime: true})
			kind := gypKind(cmd)
			if kind == gypQuery {
				continue
			}
			// It runs a program of its own: an install hook in all but name.
			s.findings = append(s.findings, Finding{Rule: RuleInstallHook, File: f.Path, Line: line, Snippet: "runs at install: " + shorten(cmd), InstallTime: true})
			if kind == gypShell {
				s.add(Finding{Rule: RuleExec, File: f.Path, Line: line, Snippet: shorten(cmd), InstallTime: true})
			}
			lower := []byte(strings.ToLower(cmd))
			for _, p := range join(generic, shellPatterns) {
				if p.mayMatch(lower) && p.re.MatchString(cmd) {
					s.add(Finding{Rule: p.rule, File: f.Path + " (command)", Line: line, Snippet: shorten(cmd), InstallTime: true})
				}
			}
			for _, m := range scriptFile.FindAllStringSubmatch(cmd, -1) {
				// Commands run in the folder of the .gyp file; a .gypi
				// runs in the folder of the file that includes it.
				p := strings.TrimPrefix(m[1], "./")
				s.installFiles[path.Join(dir, p)] = true
				s.installFiles[path.Clean(p)] = true
			}
		}
	}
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

// gypCommands finds the commands of the command expansions in a GYP file,
// up to the parenthesis that closes them.
func gypCommands(text string) []gypCommand {
	var out []gypCommand
	next := 0
	for _, m := range gypExpansion.FindAllStringSubmatchIndex(text, -1) {
		if len(out) >= 50 {
			break
		}
		start := m[1] - 1 // the '('
		if start < next {
			continue // inside the previous command
		}
		depth, k := 0, start
		for ; k < len(text) && k-start < 600 && text[k] != '\n'; k++ {
			if text[k] == '(' {
				depth++
			} else if text[k] == ')' {
				depth--
				if depth == 0 {
					break
				}
			}
		}
		if depth != 0 || k >= len(text) || text[k] != ')' {
			continue
		}
		if cmd := strings.TrimSpace(text[start+1 : k]); cmd != "" {
			out = append(out, gypCommand{name: text[m[2]:m[3]], cmd: cmd, off: start})
		}
		next = k
	}
	return out
}

// gypArgv turns a command given as a list, '<!(["node", "x.js"])', which
// gyp runs without a shell, into the words of a command line.
func gypArgv(cmd string) string {
	if !strings.HasPrefix(cmd, "[") || !strings.HasSuffix(cmd, "]") {
		return cmd
	}
	var words []string
	for _, w := range strings.Split(cmd[1:len(cmd)-1], ",") {
		if w = strings.Trim(strings.TrimSpace(w), `'"`); w != "" {
			words = append(words, w)
		}
	}
	return strings.Join(words, " ")
}

// gypUnescape undoes the quoting of a command written inside a GYP
// string: '<!(node -p "require(\'x\')")'.
func gypUnescape(s string) string {
	return strings.NewReplacer(`\'`, `'`, `\"`, `"`, `\\`, `\`).Replace(s)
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
	if scriptFile.MatchString(" " + cmd) {
		return gypScript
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
