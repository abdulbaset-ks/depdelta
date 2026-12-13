package inspect

import (
	"fmt"
	"sort"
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
}

func collect(findings []Finding) facts {
	f := facts{any: map[Rule]bool{}, install: map[Rule]bool{}}
	for _, x := range findings {
		f.any[x.Rule] = true
		if x.InstallTime {
			f.install[x.Rule] = true
		}
	}
	return f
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
		return f.has(RuleExfil) && f.has(RuleEnvHarvest, RuleSystemInfo, RuleSecretFiles, RuleNetwork, RuleExec)
	}},
	{Malicious, "downloads and runs a program during installation", func(f facts) bool {
		return f.hookDoes(RuleDownloadExec)
	}},
	{Malicious, "collects system or environment details at install time and has network access", func(f facts) bool {
		return f.hook() && f.hookDoes(RuleSystemInfo, RuleEnvHarvest) && f.has(RuleNetwork, RuleExfil, RuleIPURL)
	}},
	{Malicious, "decodes a hidden payload and runs it", func(f facts) bool {
		return f.has(RuleDecodeExec) && (f.has(RuleNetwork, RuleExec, RuleEncoded, RuleObfuscated) || f.hook())
	}},
	{Malicious, "reads credentials or wallets and has network access at install time", func(f facts) bool {
		return f.has(RuleSecretFiles) && f.has(RuleNetwork) && f.hook()
	}},
	{Malicious, "collects all environment variables and has network access", func(f facts) bool {
		return f.has(RuleEnvHarvest) && f.has(RuleNetwork, RuleIPURL, RuleExfil) && f.has(RuleSystemInfo, RuleSecretFiles, RuleExec)
	}},
	{Suspicious, "runs a command at install time that uses the network or other programs", func(f facts) bool {
		return f.hook() && f.hookDoes(RuleNetwork, RuleExec, RuleIPURL, RuleDynamicCode)
	}},
	{Suspicious, "contains machine-obfuscated code", func(f facts) bool { return f.has(RuleObfuscated) }},
	{Suspicious, "decodes and runs a string at runtime", func(f facts) bool { return f.has(RuleDecodeExec) }},
	{Suspicious, "arranges to run again later (cron, startup items, SSH keys)", func(f facts) bool { return f.has(RulePersistence) }},
	{Suspicious, "contacts a service commonly used to receive stolen data", func(f facts) bool { return f.has(RuleExfil) }},
	{Suspicious, "reads credential files and has network access", func(f facts) bool {
		return f.has(RuleSecretFiles) && f.has(RuleNetwork, RuleIPURL)
	}},
	{Suspicious, "collects all environment variables and has network access", func(f facts) bool {
		return f.has(RuleEnvHarvest) && f.has(RuleNetwork, RuleIPURL)
	}},
	{Suspicious, "talks to a raw IP address", func(f facts) bool { return f.has(RuleIPURL) && f.has(RuleNetwork, RuleExec) }},
	{Suspicious, "runs downloaded programs", func(f facts) bool { return f.has(RuleDownloadExec) }},
	{Suspicious, "hides a large encoded blob next to code that runs it", func(f facts) bool {
		return f.has(RuleEncoded) && f.has(RuleDynamicCode, RuleExec)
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
	nv := Assess(new)
	if nv.Level == Clean {
		return Verdict{}
	}
	ov := Assess(old)
	oldRules := collect(old)
	var fresh []Finding
	for _, x := range new {
		if !oldRules.any[x.Rule] || (x.InstallTime && !oldRules.install[x.Rule]) {
			fresh = append(fresh, x)
		}
	}
	if nv.Level <= ov.Level {
		// Same level as before: only alarm if the new reasons are new.
		var newReasons []string
		for _, r := range nv.Reasons {
			if !contains(ov.Reasons, r) {
				newReasons = append(newReasons, r)
			}
		}
		if len(newReasons) == 0 || len(fresh) == 0 {
			return Verdict{}
		}
		nv.Reasons = newReasons
	}
	nv.Findings = fresh
	if len(nv.Findings) == 0 {
		nv.Findings = new
	}
	return nv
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
