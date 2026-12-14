package inspect

import (
	"path"
	"regexp"
	"strings"
)

// npm builds a package with node-gyp at install time when the package has
// a binding.gyp at its root, even with no install script in package.json.
// binding.gyp is a GYP file, and its command expansions, '<!(cmd)' and
// '<!@(cmd)', run cmd while the build is configured: install-time code that
// a look at the "scripts" field misses.

// nativeBuild records a root binding.gyp, its command expansions, and the
// files it runs, which become install-time files.
func (s *scanner) nativeBuild(files []File) {
	for _, f := range files {
		if f.Path != "binding.gyp" || isBinary(f.Data) {
			continue
		}
		s.meta(RuleNativeBuild, f.Path, "binding.gyp")
		s.installFiles[f.Path] = true // scripts it names run at install time too
		lines := newLineIndex(f.Data)
		for _, c := range gypCommands(string(f.Data)) {
			line, _ := lines.at(c.off)
			cmd := gypUnescape(c.cmd)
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
				s.installFiles[path.Clean(strings.TrimPrefix(m[1], "./"))] = true
			}
		}
	}
}

type gypCommand struct {
	cmd string
	off int
}

// gypCommands finds the commands of '<!(...)' and '<!@(...)' expansions,
// up to the parenthesis that closes them.
func gypCommands(text string) []gypCommand {
	var out []gypCommand
	for i := 0; i < len(text) && len(out) < 50; {
		j := strings.Index(text[i:], "<!")
		if j < 0 {
			break
		}
		start := i + j + 2
		if start < len(text) && text[start] == '@' {
			start++
		}
		i = start
		if start >= len(text) || text[start] != '(' {
			continue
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
			out = append(out, gypCommand{cmd: cmd, off: start})
		}
		i = k
	}
	return out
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
	gypShellCmd   = regexp.MustCompile(`(?i)(?:^|[\s;&|(])(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|curl|wget|nc|ncat|certutil|bitsadmin)(?:\s|$)`)
	gypChain      = regexp.MustCompile("[|;`]|&&|\\$\\(")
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
	if scriptFile.MatchString(" " + cmd) {
		return gypScript
	}
	return gypQuery
}

// nativeChanges judges binding.gyp across an upgrade: a binding.gyp that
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
		case x.Rule == RuleInstallHook && x.File == "binding.gyp":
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
		case x.Rule == RuleInstallHook && x.File == "binding.gyp" && !oldCmds[x.Snippet]:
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
