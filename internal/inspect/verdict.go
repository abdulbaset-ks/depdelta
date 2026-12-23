package inspect

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/typo"
)

// Level is how alarming a package version looks.
type Level int

const (
	Clean Level = iota
	// Suspicious: worth a human look; legitimate packages sometimes do this.
	Suspicious
	// Malicious: a combination seen in malware and rarely in real packages.
	Malicious
)

func (l Level) String() string { return [...]string{"clean", "suspicious", "malicious"}[l] }

// MarshalText renders levels as words in JSON.
func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// Verdict summarizes the findings of one package version.
type Verdict struct {
	Level Level `json:"level"`
	// Reasons explain the level in plain words.
	Reasons  []string  `json:"reasons,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

type facts struct {
	any, install map[Rule]bool
	byFile       map[string]map[Rule]bool
	byWhole      map[string]map[Rule]bool // like byFile, with regions merged
	entry        map[string]bool          // files that run on import
}

func collect(findings []Finding) facts {
	f := facts{any: map[Rule]bool{}, install: map[Rule]bool{}, byFile: map[string]map[Rule]bool{}, byWhole: map[string]map[Rule]bool{}, entry: map[string]bool{"index.js": true}}
	for _, x := range findings {
		if x.Rule == RuleEntry {
			f.entry[x.File] = true
			continue
		}
		f.any[x.Rule] = true
		if x.InstallTime {
			f.install[x.Rule] = true
		}
		file := x.File
		if i := strings.Index(file, " ("); i >= 0 {
			file = file[:i] // "package.json (postinstall)"
		}
		if x.Region > 0 {
			file += fmt.Sprintf("#%d", x.Region)
		}
		if f.byFile[file] == nil {
			f.byFile[file] = map[Rule]bool{}
		}
		f.byFile[file][x.Rule] = true
		whole := strings.SplitN(file, "#", 2)[0]
		if f.byWhole[whole] == nil {
			f.byWhole[whole] = map[Rule]bool{}
		}
		f.byWhole[whole][x.Rule] = true
	}
	return f
}

// same reports a file that triggers one rule of each group. Behaviors are
// far more telling together in one file than spread over a large package.
func (f facts) same(groups ...[]Rule) bool { return within(f.byFile, groups) }

func within(files map[string]map[Rule]bool, groups [][]Rule) bool {
	for _, rules := range files {
		ok := true
		for _, g := range groups {
			hit := false
			for _, r := range g {
				hit = hit || rules[r]
			}
			ok = ok && hit
		}
		if ok {
			return true
		}
	}
	return false
}

func rs(rules ...Rule) []Rule { return rules }

// isEntryPoint reports a file that runs as soon as the package is imported.
func (f facts) isEntryPoint(file string) bool {
	return f.entry[strings.SplitN(file, "#", 2)[0]]
}

func (f facts) has(rules ...Rule) bool {
	for _, r := range rules {
		if f.any[r] {
			return true
		}
	}
	return false
}

// hook reports install-time code: a declared hook, or install-time files
// doing something.
func (f facts) hook() bool { return f.install[RuleInstallHook] }

func (f facts) hookDoes(rules ...Rule) bool {
	for _, r := range rules {
		if f.install[r] {
			return true
		}
	}
	return false
}

// rule is one verdict rule: when match holds, the level applies.
type rule struct {
	level  Level
	reason string
	match  func(facts) bool
}

var verdictRules = []rule{
	{Malicious, "sends data to a service commonly used to receive stolen data", func(f facts) bool {
		return f.same(rs(RuleExfil), rs(RuleEnvHarvest, RuleSystemInfo, RuleSecretFiles, RuleDecode, RuleObfuscated, RuleEncoded)) ||
			f.hookDoes(RuleExfil)
	}},
	{Malicious, "downloads and runs a program during installation", func(f facts) bool {
		return f.hookDoes(RuleDownloadExec)
	}},
	{Malicious, "collects system or environment details at install time and sends them out", func(f facts) bool {
		return f.hook() && f.hookDoes(RuleSystemInfo, RuleEnvHarvest, RuleSecretFiles) && f.hookDoes(RuleNetwork, RuleExfil, RuleIPURL)
	}},
	{Malicious, "decodes a hidden payload and runs it", func(f facts) bool {
		return f.same(rs(RuleDecodeExec), rs(RuleNetwork, RuleExec, RuleEncoded, RuleObfuscated)) || f.hookDoes(RuleDecodeExec)
	}},
	{Malicious, "reads credentials or wallets and sends them out", func(f facts) bool {
		return f.same(rs(RuleSecretFiles), rs(RuleNetwork, RuleExfil, RuleIPURL), rs(RuleEnvHarvest, RuleExfil, RuleEncoded, RuleObfuscated))
	}},
	{Malicious, "collects all environment variables and sends them out", func(f facts) bool {
		return f.same(rs(RuleEnvHarvest), rs(RuleNetwork, RuleIPURL, RuleExfil), rs(RuleSystemInfo, RuleSecretFiles))
	}},
	{Malicious, "runs obfuscated or encoded code at install time", func(f facts) bool {
		return f.hookDoes(RuleObfuscated) || f.hookDoes(RuleDecodeExec) ||
			(f.hookDoes(RuleExec, RuleDynamicCode) && f.hookDoes(RuleDecode) && f.hook())
	}},
	{Malicious, "hides code off-screen after a long run of spaces", func(f facts) bool {
		return f.same(rs(RuleHidden), rs(RuleDynamicCode, RuleExec, RuleNetwork, RuleObfuscated, RuleDecode, RuleEnvHarvest)) || f.hookDoes(RuleHidden)
	}},
	{Malicious, "starts a Windows program malware uses to run payloads during installation", func(f facts) bool {
		return f.hookDoes(RuleLOLBin) && f.hook()
	}},
	{Malicious, "starts a hidden background process during installation", func(f facts) bool {
		return f.hookDoes(RuleBackground) && f.hook()
	}},
	{Malicious, "sends user or machine details when installed or imported", func(f facts) bool {
		for file, rules := range f.byFile {
			if (rules[RuleSystemInfo] || rules[RuleEnvHarvest]) && (rules[RuleNetwork] || rules[RuleIPURL] || rules[RuleExfil]) &&
				(f.install[RuleSystemInfo] || f.install[RuleEnvHarvest] || f.isEntryPoint(file)) {
				return true
			}
		}
		return false
	}},
	{Malicious, "downloads a program and runs it", func(f facts) bool {
		// Fetch, save, run, in one place, with a sign of hiding: a temp
		// folder, a raw IP, decryption, a detached process. This is how the
		// 2026 hijacks of popular PyPI packages delivered their payloads.
		return f.same(rs(RuleNetwork, RuleIPURL), rs(RuleExec, RuleDynamicCode), rs(RuleDrop, RuleTempExec),
			rs(RuleTempExec, RuleBackground, RuleIPURL, RuleXor, RuleDecode, RuleHidden))
	}},
	{Malicious, "opens a remote shell for an attacker (reverse shell)", func(f facts) bool {
		return f.same(rs(RuleShell), rs(RuleSocket))
	}},
	{Malicious, "unpacks a hidden payload and loads it as a module", func(f facts) bool {
		// The loader and the decoding sit together; the blob can be anywhere
		// in the file, since it can be larger than a region.
		for file, rules := range f.byFile {
			whole := f.byWhole[strings.SplitN(file, "#", 2)[0]]
			if rules[RuleCompile] && (rules[RuleDecode] || rules[RuleXor]) && (whole[RuleEncoded] || whole[RuleNetwork] || whole[RuleIPURL]) {
				return true
			}
		}
		return false
	}},
	{Malicious, "downloads code and runs it", func(f facts) bool {
		return f.same(rs(RuleRemoteEval), rs(RuleNetwork, RuleIPURL, RuleSocket))
	}},
	{Malicious, "decrypts a hidden payload and runs it", func(f facts) bool {
		return f.same(rs(RuleXor), rs(RuleExec, RuleDynamicCode, RuleDrop), rs(RuleDecode, RuleNetwork, RuleIPURL, RuleEncoded))
	}},
	{Malicious, "starts a cryptocurrency miner", func(f facts) bool {
		return f.same(rs(RuleMiner), rs(RuleExec, RuleBackground, RuleDownloadExec)) ||
			(f.hook() && f.hookDoes(RuleMiner) && f.hookDoes(RuleExec, RuleBackground, RuleDownloadExec))
	}},
	{Malicious, "uses a placeholder version and runs code at install time", func(f facts) bool {
		return f.has(RuleOddVersion) && f.hook() && f.hookDoes(RuleNetwork, RuleExec, RuleSystemInfo, RuleEnvHarvest, RuleIPURL, RuleExfil, RuleDecode)
	}},
	{Suspicious, "uses a placeholder version like 99.9.9, a dependency-confusion trick", func(f facts) bool { return f.has(RuleOddVersion) }},
	{Suspicious, "runs code at install time that uses the network or other programs", func(f facts) bool {
		return f.hook() && f.hookDoes(RuleNetwork, RuleIPURL, RuleDynamicCode, RuleObfuscated, RuleEncoded, RuleSystemInfo, RuleEnvHarvest, RuleSecretFiles)
	}},
	{Malicious, "publishes packages during installation, like a worm", func(f facts) bool { return f.hookDoes(RuleSelfPublish) }},
	{Suspicious, "publishes npm packages by itself", func(f facts) bool { return f.has(RuleSelfPublish) }},
	{Suspicious, "carries a cryptocurrency miner's settings (a wallet address or mining pool)", func(f facts) bool { return f.has(RuleMiner) }},
	{Suspicious, "contains machine-obfuscated code", func(f facts) bool { return f.has(RuleObfuscated) }},
	{Suspicious, "hides code off-screen after a long run of spaces", func(f facts) bool { return f.has(RuleHidden) }},
	{Suspicious, "starts a Windows program malware uses to run payloads", func(f facts) bool { return f.same(rs(RuleLOLBin), rs(RuleExec)) }},
	{Suspicious, "ships a program and runs code at install time", func(f facts) bool { return f.has(RuleBinary) && f.hook() }},
	{Suspicious, "decodes and runs a string at runtime", func(f facts) bool { return f.has(RuleDecodeExec) }},
	{Suspicious, "arranges to run again later (cron, startup items, SSH keys, editor, AI agent or CI settings)", func(f facts) bool { return f.has(RulePersistence) }},
	{Suspicious, "runs a shell or network command from binding.gyp at install time", func(f facts) bool {
		for file, rules := range f.byWhole {
			if isGypFile(file) && (rules[RuleExec] || rules[RuleNetwork] || rules[RuleDownloadExec]) {
				return true
			}
		}
		return false
	}},
	{Suspicious, "contacts a service commonly used to receive stolen data", func(f facts) bool { return f.has(RuleExfil) }},
	{Suspicious, "reads credential files and has network access", func(f facts) bool {
		return f.same(rs(RuleSecretFiles), rs(RuleNetwork, RuleIPURL))
	}},
	{Suspicious, "collects all environment variables and has network access", func(f facts) bool {
		return f.same(rs(RuleEnvHarvest), rs(RuleNetwork, RuleIPURL))
	}},
	{Suspicious, "talks to a raw IP address", func(f facts) bool { return f.same(rs(RuleIPURL), rs(RuleNetwork, RuleExec)) }},
	{Suspicious, "runs downloaded programs", func(f facts) bool { return f.has(RuleDownloadExec, RuleRemoteEval) }},
	{Suspicious, "runs a program from a temporary folder", func(f facts) bool {
		return f.same(rs(RuleTempExec), rs(RuleExec, RuleBackground))
	}},
	{Suspicious, "hides a large encoded blob next to code that runs it", func(f facts) bool {
		return f.same(rs(RuleEncoded), rs(RuleDynamicCode, RuleExec))
	}},
}

// Assess judges one package version's findings.
func Assess(findings []Finding) Verdict {
	f := collect(findings)
	v := Verdict{Findings: findings}
	for _, r := range verdictRules {
		if r.match(f) {
			if r.level > v.Level {
				v.Level = r.level
			}
			if r.level == v.Level || len(v.Reasons) < 3 {
				v.Reasons = append(v.Reasons, r.reason)
			}
		}
	}
	// Keep only reasons at the final level, to stay readable.
	var keep []string
	for _, r := range verdictRules {
		if r.level == v.Level && contains(v.Reasons, r.reason) && !contains(keep, r.reason) {
			keep = append(keep, r.reason)
		}
	}
	v.Reasons = keep
	if v.Level == Clean {
		v.Reasons = nil
	}
	return v
}

// Compare judges a new version against the version it replaces. Behavior
// the old version already had is not news, so the result only alarms when
// the new version looks worse, and its findings are limited to rules the old
// version did not trigger.
func Compare(old, new []Finding) Verdict {
	unused := unusedDependencies(old, new)
	added := addedDependencies(old, new).without(unused)
	extra := []signal{unused, added.signal(), nativeChanges(old, new)}
	finish := func(v Verdict) Verdict {
		for _, g := range extra {
			v = g.apply(v)
		}
		return v
	}
	if Assess(new).Level == Clean {
		return finish(Verdict{})
	}
	// Judge each file against its own previous version. A trusted package
	// that already uses the network somewhere must not hide injected code
	// that also uses it: what matters is what changed, and where.
	oldByFile := map[string]map[Rule]bool{}
	oldInstall := map[Rule]bool{}
	for _, x := range old {
		f := baseFile(x.File)
		if oldByFile[f] == nil {
			oldByFile[f] = map[Rule]bool{}
		}
		oldByFile[f][x.Rule] = true
		if x.InstallTime {
			oldInstall[x.Rule] = true
		}
	}
	changed := map[string]bool{}
	var fresh []Finding
	for _, x := range new {
		if IsMeta(x.Rule) {
			continue
		}
		f := baseFile(x.File)
		if !oldByFile[f][x.Rule] || (x.InstallTime && !oldInstall[x.Rule]) {
			changed[f] = true
			fresh = append(fresh, x)
		}
	}
	if len(fresh) == 0 {
		return finish(Verdict{})
	}
	// The context of a change: every finding of the changed files, plus
	// the install hooks that decide whether code runs at install time.
	subset := func(fs []Finding) []Finding {
		var out []Finding
		for _, x := range fs {
			if changed[baseFile(x.File)] || x.Rule == RuleInstallHook || x.Rule == RuleOddVersion || x.Rule == RuleEntry {
				out = append(out, x)
			}
		}
		return out
	}
	nv, ov := Assess(subset(new)), Assess(subset(old))
	if nv.Level == Clean {
		return finish(Verdict{})
	}
	if nv.Level <= ov.Level {
		var newReasons []string
		for _, r := range nv.Reasons {
			if !contains(ov.Reasons, r) {
				newReasons = append(newReasons, r)
			}
		}
		if len(newReasons) == 0 {
			return finish(Verdict{})
		}
		nv.Reasons = newReasons
	}
	nv.Findings = fresh
	return finish(nv)
}

// NeedsBaseline reports whether the version a new one replaces can make a
// difference to Compare. When it says no, Compare(old, new) is clean for any
// old version, so there is no need to download that.
func NeedsBaseline(new []Finding) bool {
	if Assess(new).Level != Clean {
		return true
	}
	for _, x := range new {
		switch x.Rule {
		case RuleDependency, RuleUnusedDep: // addedDependencies, unusedDependencies
			if !typo.Known(manifestEcosystem(x.File), x.Snippet) {
				return true
			}
		case RuleNativeBuild: // nativeChanges
			return true
		case RuleInstallHook:
			if isGypFile(x.File) {
				return true
			}
		}
	}
	return false
}

// newDeps are dependencies a release adds, when the release is a patch:
// the same major and minor version as before. Patch releases fix bugs; a
// hijacked release that slips in a malicious package looks exactly like one
// that adds a dependency in a patch.
type newDeps []Finding

func addedDependencies(old, new []Finding) newDeps {
	var oldVer, newVer string
	had := map[string]bool{}
	oldHasManifest := false
	for _, x := range old {
		switch x.Rule {
		case RuleVersion:
			oldVer = x.Snippet
			oldHasManifest = true
		case RuleDependency:
			had[x.Snippet] = true
		}
	}
	for _, x := range new {
		if x.Rule == RuleVersion {
			newVer = x.Snippet
		}
	}
	if !oldHasManifest || !samePatchLine(oldVer, newVer) {
		return nil
	}
	var out newDeps
	for _, x := range new {
		// Well-known packages are ordinary additions; attackers add packages
		// nobody uses yet.
		if x.Rule == RuleDependency && !had[x.Snippet] && !typo.Known(manifestEcosystem(x.File), x.Snippet) {
			out = append(out, x)
		}
	}
	return out
}

func manifestEcosystem(file string) lockfile.Ecosystem {
	switch path.Base(file) {
	case "PKG-INFO":
		return lockfile.PyPI
	case "Cargo.toml":
		return lockfile.CratesIO
	}
	return lockfile.Npm
}

// samePatchLine reports versions that differ only after major.minor.
func samePatchLine(a, b string) bool {
	if a == "" || b == "" || a == b {
		return false
	}
	pa, pb := strings.SplitN(strings.TrimPrefix(a, "v"), ".", 3), strings.SplitN(strings.TrimPrefix(b, "v"), ".", 3)
	return len(pa) == 3 && len(pb) == 3 && pa[0] == pb[0] && pa[1] == pb[1]
}

// without leaves out the dependencies that unused already reports.
func (d newDeps) without(unused signal) newDeps {
	var out newDeps
	for _, x := range d {
		reported := false
		for _, u := range unused.findings {
			reported = reported || strings.HasPrefix(u.Snippet, x.Snippet+":")
		}
		if !reported {
			out = append(out, x)
		}
	}
	return out
}

func (d newDeps) signal() signal {
	if len(d) == 0 {
		return signal{}
	}
	var names []string
	for _, x := range d {
		names = append(names, x.Snippet)
	}
	return signal{level: Suspicious, reasons: []string{"a patch release adds new dependencies: " + nameList(names)}, findings: d}
}

// nameList joins names in order, at most three of them.
func nameList(names []string) string {
	names = append([]string(nil), names...)
	sort.Strings(names)
	if len(names) > 3 {
		names = append(names[:3], fmt.Sprintf("and %d more", len(names)-3))
	}
	return strings.Join(names, ", ")
}

// signal is a judgment about an upgrade that file-by-file comparison
// cannot make: what the release adds to the manifest or the build.
type signal struct {
	level    Level
	reasons  []string
	findings []Finding
}

// apply raises v to the signal's level. Reasons at the higher level come
// first.
func (g signal) apply(v Verdict) Verdict {
	if g.level == Clean {
		return v
	}
	if g.level > v.Level {
		v.Level = g.level
		v.Reasons = append(append([]string(nil), g.reasons...), v.Reasons...)
	} else {
		v.Reasons = append(v.Reasons, g.reasons...)
	}
	v.Findings = append(v.Findings, g.findings...)
	return v
}

// baseFile strips the hook note from "package.json (postinstall)".
func baseFile(f string) string {
	if i := strings.Index(f, " ("); i >= 0 {
		return f[:i]
	}
	return f
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Summary describes findings by rule, for logs and tests.
func Summary(findings []Finding) string {
	counts := map[Rule]int{}
	for _, f := range findings {
		counts[f.Rule]++
	}
	var keys []string
	for r, n := range counts {
		keys = append(keys, fmt.Sprintf("%s:%d", r, n))
	}
	sort.Strings(keys)
	return fmt.Sprint(keys)
}
