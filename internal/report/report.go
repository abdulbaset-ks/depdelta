// Package report renders analysis results as text, Markdown or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/inspect"
	"github.com/abdulbaset-ks/depdelta/internal/version"
)

// Summary counts what a result contains.
type Summary struct {
	Files      int            `json:"files"`
	Changes    int            `json:"changes"`
	ByKind     map[string]int `json:"by_kind"`
	Introduced map[string]int `json:"introduced_vulns_by_severity"`
	// IntroducedTotal counts distinct vulnerabilities per package.
	IntroducedTotal int            `json:"introduced_vulns"`
	Resolved        int            `json:"resolved_vulns"`
	Remaining       int            `json:"remaining_vulns"`
	Flagged         int            `json:"flagged_changes"`
	ByFlag          map[string]int `json:"by_flag"`
	// Ignored counts findings suppressed by the repository config.
	Ignored int `json:"ignored_findings,omitempty"`
	// DevIntroduced counts the introduced vulnerabilities in dev-only
	// changes, which --vulnerability-scope runtime leaves out of fail-on.
	// Changes that bring known malware always count and are left out.
	DevIntroduced int `json:"dev_introduced_vulns,omitempty"`
}

// Summarize counts a result.
func Summarize(r *analyze.Result) Summary {
	s := Summary{Files: len(r.Files), ByKind: map[string]int{}, Introduced: map[string]int{}, ByFlag: map[string]int{}}
	for _, f := range r.Files {
		for _, c := range f.Changes {
			s.Changes++
			s.ByKind[string(c.Kind)]++
			for _, v := range c.Introduced {
				s.Introduced[v.Severity.String()]++
				s.IntroducedTotal++
			}
			if c.Dev && !c.IntroducesMalware() {
				s.DevIntroduced += len(c.Introduced)
			}
			s.Resolved += len(c.Resolved)
			s.Remaining += len(c.Remaining)
			if attention(c) {
				s.Flagged++
			}
			for _, fl := range c.Flags {
				s.ByFlag[string(fl)]++
			}
		}
	}
	for _, i := range r.Ignored {
		s.Ignored += i.Count()
	}
	return s
}

// noFiles says why a report lists no lockfile.
func noFiles(r *analyze.Result) string {
	if len(r.Unread) > 0 {
		return "No lockfile was compared."
	}
	return "No lockfile changes found."
}

// unreadNote warns about changed lockfiles that could not be read, or is "".
func unreadNote(r *analyze.Result) string {
	n := len(r.Unread)
	if n == 0 {
		return ""
	}
	names := r.Unread
	more := ""
	if n > 5 {
		names, more = names[:5], fmt.Sprintf(" and %d more", n-5)
	}
	return plural(n, "changed lockfile") + " could not be read, so nothing in " + map[bool]string{true: "it", false: "them"}[n == 1] +
		" was checked: " + strings.Join(names, ", ") + more
}

// attention reports whether a change deserves a reviewer's eye. A major
// version bump alone is informational.
func attention(c analyze.Change) bool {
	for _, f := range c.Flags {
		if f != analyze.FlagMajor {
			return true
		}
	}
	return false
}

// Data is everything a report shows.
type Data struct {
	Result     *analyze.Result
	Violations []string
	// Policy is the --fail-on value, for display.
	Policy string
	// PolicyFile names the config file the policy came from; empty when it
	// came from --fail-on.
	PolicyFile string
	// MinAge is the --min-age setting, for display.
	MinAge time.Duration
	Now    time.Time
	// RuntimeOnly is true when the policy checks a severity and leaves
	// vulnerabilities in dev-only changes out of it (--vulnerability-scope
	// runtime). Reports still list them, marked as not counted.
	RuntimeOnly bool
	// ScopeFile names the config file the scope came from; empty when it
	// came from --vulnerability-scope.
	ScopeFile string
}

// uncounted reports whether the policy leaves a change's vulnerabilities
// out of its severity check.
func (d Data) uncounted(c analyze.Change) bool {
	return d.RuntimeOnly && c.Dev && !c.IntroducesMalware()
}

// uncountedNote explains why a dev change's vulnerabilities do not fail
// the check.
const uncountedNote = "dev dependency: not counted toward the policy (vulnerability-scope: runtime)"

// JSON writes the machine-readable report.
func JSON(w io.Writer, d Data) error {
	out := struct {
		SchemaVersion int               `json:"schema_version"`
		Tool          map[string]string `json:"tool"`
		Summary       Summary           `json:"summary"`
		Failed        bool              `json:"failed"`
		Violations    []string          `json:"violations"`
		// VulnerabilityScope is "runtime" when the severity check leaves
		// out dev-only changes.
		VulnerabilityScope string `json:"vulnerability_scope,omitempty"`
		*analyze.Result
	}{
		SchemaVersion: 1,
		Tool:          map[string]string{"name": "depdelta", "version": version.Version},
		Summary:       Summarize(d.Result),
		Failed:        len(d.Violations) > 0,
		Violations:    append([]string{}, d.Violations...),
		Result:        d.Result,
	}
	if d.RuntimeOnly {
		out.VulnerabilityScope = analyze.ScopeRuntime
	}
	if out.Result.Files == nil {
		r := *out.Result
		r.Files = []analyze.File{}
		out.Result = &r
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}

// ---- shared helpers ----

var severityOrder = []string{"critical", "high", "moderate", "low", "unknown"}

func severityCounts(m map[string]int) string {
	var parts []string
	for _, s := range severityOrder {
		if n := m[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	return strings.Join(parts, ", ")
}

var kindOrder = []diff.Kind{diff.Added, diff.Upgraded, diff.Downgraded, diff.Changed, diff.Removed}

func kindCounts(m map[string]int) string {
	var parts []string
	for _, k := range kindOrder {
		if n := m[string(k)]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, k))
		}
	}
	return strings.Join(parts, ", ")
}

func fileKinds(f analyze.File) map[string]int {
	m := map[string]int{}
	for _, c := range f.Changes {
		m[string(c.Kind)]++
	}
	return m
}

// changeLabel names a change and its versions, marking dev-only ones.
func changeLabel(c analyze.Change) string {
	s := c.Name + " " + versions(c)
	if c.Dev {
		s += " (dev)"
	}
	return s
}

// versions renders the version transition of a change.
func versions(c analyze.Change) string {
	from, to := strings.Join(c.From, ", "), strings.Join(c.To, ", ")
	switch c.Kind {
	case diff.Added:
		return to
	case diff.Removed:
		return from
	}
	return from + " → " + to
}

// plural formats a count with an English noun: 1 change, 2 changes,
// 2 vulnerabilities.
func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, word)
	}
	if len(word) > 1 && word[len(word)-1] == 'y' && !strings.ContainsRune("aeiou", rune(word[len(word)-2])) {
		return fmt.Sprintf("%d %sies", n, strings.TrimSuffix(word, "y"))
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// age renders how long ago t was, coarsely.
func age(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Hour:
		return "less than an hour ago"
	case d < 48*time.Hour:
		return plural(int(d.Hours()), "hour") + " ago"
	}
	return plural(int(d.Hours()/24), "day") + " ago"
}

// flagNote explains a flag in a few words.
func flagNote(c analyze.Change, f analyze.Flag, now time.Time) string {
	switch f {
	case analyze.FlagInstallScript:
		return "runs an install script"
	case analyze.FlagRecent, analyze.FlagLicenseDenied, analyze.FlagLicenseChanged, analyze.FlagDeprecated:
		return metadataNote(c, f, now)
	case analyze.FlagMajor:
		return "major version bump"
	case analyze.FlagMalicious, analyze.FlagSuspicious:
		label := "suspicious code"
		if f == analyze.FlagMalicious {
			label = "code looks malicious"
		}
		if c.Inspection == nil {
			return label
		}
		if len(c.To) > 1 && c.Inspection.Version != "" {
			label += " in " + c.Inspection.Version
		}
		return label + ": " + strings.Join(c.Inspection.Reasons, "; ")
	case analyze.FlagNotInspected:
		var parts []string
		for _, n := range c.NotInspected {
			parts = append(parts, n.Version+": "+strings.Join(n.Reasons, "; "))
		}
		return "code not fully inspected, so it may not be clean: " + strings.Join(parts, "; ")
	case analyze.FlagTyposquat:
		if c.Typosquat != nil {
			return fmt.Sprintf("name looks like the popular package %s (%s)", c.Typosquat.Target, c.Typosquat.How)
		}
		return "name looks like a popular package"
	case analyze.FlagProvenanceLost:
		return "published without the provenance or trusted publishing the previous version had (a sign of a stolen token)"
	case analyze.FlagSourceChanged:
		return sourceChangedNote(c)
	case analyze.FlagNonRegistry:
		if note := registryNote(c); note != "" {
			return note + "; any checks are of the public package of that name"
		}
		return sourceNote(c) + "; not checked for vulnerabilities or malware"
	case analyze.FlagNewPublisher:
		return fmt.Sprintf("published by %s; the previous version by %s", inspect.Sanitize(c.Publisher), inspect.Sanitize(c.PreviousPublisher))
	}
	return string(f)
}

// metadataNote explains a flag that comes from registry metadata. When the
// change adds several versions it names the ones the flag is about.
func metadataNote(c analyze.Change, f analyze.Flag, now time.Time) string {
	note := func(v analyze.VersionInfo) string {
		switch f {
		case analyze.FlagRecent:
			if v.PublishedAt != nil {
				return "published " + age(now, *v.PublishedAt)
			}
			return "publish date unknown: the version is public but deps.dev does not have it yet, so it is probably very new"
		case analyze.FlagLicenseDenied:
			return fmt.Sprintf("license %s is not allowed by the repository config", v.License)
		case analyze.FlagLicenseChanged:
			return fmt.Sprintf("license changed: %s → %s", v.PreviousLicense, v.License)
		}
		return "deprecated by its maintainers"
	}
	var parts []string
	for _, v := range c.Versions {
		if v.HasFlag(f) {
			parts = append(parts, v.Version+": "+note(v))
		}
	}
	if len(parts) == 0 {
		return note(analyze.VersionInfo{License: c.License, PreviousLicense: c.PreviousLicense, PublishedAt: c.PublishedAt})
	}
	return strings.Join(parts, "; ")
}

// maxSource bounds how much of a source a report shows.
const maxSource = 200

// sourceNote says where a non-registry change installs from. Sources come
// from the change under review: control characters are replaced and long
// ones shortened.
func sourceNote(c analyze.Change) string {
	if note := registryNote(c); note != "" {
		return note
	}
	if len(c.Sources) == 0 {
		if len(c.SourceChanges) > 0 {
			return sourceChangedNote(c)
		}
		return "installed from outside the registry"
	}
	src := shortLine(inspect.Sanitize(c.Sources[0]), maxSource)
	var s string
	switch {
	case strings.HasPrefix(c.Sources[0], "path:"):
		s = "installed from a folder outside the repository: " + src
	case strings.HasPrefix(c.Sources[0], "file:"):
		s = "installed from a local archive: " + src
	default:
		s = "installed from " + src + ", not the registry"
		if c.Host != "" {
			s += " (host " + inspect.Sanitize(c.Host) + ")"
		}
	}
	if n := len(c.Sources) - 1; n > 0 {
		s += fmt.Sprintf(" and %s", plural(n, "other source"))
	}
	return s
}

// allowedNote says that a change's non-registry source is allowed by the
// repository config.
func allowedNote(c analyze.Change) string {
	where := c.Host
	if where == "" && len(c.Sources) == 0 && len(c.SourceChanges) > 0 {
		where = sourceText(c.SourceChanges[0].To)
	}
	if where == "" && len(c.Sources) > 0 {
		where = shortLine(c.Sources[0], 80)
	}
	return "source " + inspect.Sanitize(where) + " allowed by config"
}

// evidenceLines describes inspection findings as "file:line: snippet".
func evidenceLines(c analyze.Change, n int) []string {
	if c.Inspection == nil {
		return nil
	}
	var out []string
	for _, f := range c.Inspection.Findings {
		if len(out) == n {
			break
		}
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		line := loc + " [" + string(f.Rule) + "]"
		if f.InstallTime {
			line += " (runs at install)"
		}
		if f.Snippet != "" {
			line += ": " + f.Snippet
		}
		out = append(out, line)
	}
	return out
}

// Printable makes text safe for a terminal or a CI log: control characters
// are replaced, so text from a lockfile or package cannot move the cursor or
// start a line of its own, and the markers that make GitHub Actions read a
// line as a command ("::error::" at its start, "##[error]" anywhere) are
// broken up.
func Printable(s string) string {
	s = strings.ReplaceAll(inspect.Sanitize(s), "##[", "# #[")
	if rest, ok := strings.CutPrefix(strings.TrimSpace(s), "::"); ok {
		s = ": :" + rest
	}
	return s
}

func otherFlags(c analyze.Change) []analyze.Flag {
	var out []analyze.Flag
	for _, f := range c.Flags {
		if f != analyze.FlagVulnerable {
			out = append(out, f)
		}
	}
	return out
}

// ignoredWhat says what an ignore entry suppressed: "lodash 4.17.21:
// GHSA-xxxx, install-script".
func ignoredWhat(i analyze.Ignored) string {
	what := append([]string{}, i.Vulns...)
	for _, f := range i.Flags {
		what = append(what, string(f))
	}
	pkg := i.Package
	if len(i.Versions) > 0 {
		pkg += " " + strings.Join(i.Versions, ", ")
	}
	return pkg + ": " + strings.Join(what, ", ")
}

// ignoredWhy is the reason given for an ignore entry, and its end date.
func ignoredWhy(i analyze.Ignored) string {
	why := inspect.Sanitize(i.Reason)
	if i.Expires != "" {
		why += " (until " + i.Expires + ")"
	}
	return why
}

func fixedNote(v analyze.Vuln) string {
	switch {
	case v.Fix != "":
		return "fixed in " + v.Fix
	case len(v.Fixed) == 0:
		return "no fixed version yet"
	case v.Remedy != nil:
		// The fixes listed are for older versions than the one installed.
		return "no newer fixed version yet (fixed only in " + strings.Join(v.Fixed, ", ") + ")"
	}
	return "fixed in " + strings.Join(v.Fixed, ", ")
}

// remedyNote says how to apply a fix, or "" when there is none to apply.
func remedyNote(v analyze.Vuln) string {
	r := v.Remedy
	if r == nil || r.Version == "" {
		return ""
	}
	s := "fix: upgrade to " + r.Version
	if r.Transitive {
		s += " (transitive dependency)"
	}
	if r.Command != "" {
		s += ": " + r.Command
	}
	return s
}

// packageRemedyNote says how to fix a package, or "" when no upgrade
// removes any of its vulnerabilities.
func packageRemedyNote(c analyze.Change) string {
	r := c.Remedy
	if r == nil || r.Version == "" {
		return ""
	}
	s := "fix: upgrade to " + r.Version
	if n := len(r.Fixes) + len(r.Unfixed); n > 1 {
		if len(r.Unfixed) == 0 {
			s += fmt.Sprintf(" (fixes all %d)", n)
		} else {
			s += fmt.Sprintf(" (fixes %d of %d)", len(r.Fixes), n)
		}
	}
	if r.Transitive {
		s += ", a transitive dependency"
	}
	if r.Command != "" {
		s += ": " + r.Command
	}
	return s
}

// unfixedNote names what the package fix leaves, or "".
func unfixedNote(c analyze.Change) string {
	r := c.Remedy
	if r == nil || r.Version == "" || len(r.Unfixed) == 0 {
		return ""
	}
	return "not fixed by " + r.Version + ": " + strings.Join(r.Unfixed, ", ")
}

// remedyHint is the remedy's extra advice, or "".
func remedyHint(v analyze.Vuln) string {
	if v.Remedy == nil || v.Remedy.Version == "" {
		return ""
	}
	return v.Remedy.Hint
}

func vulnTitle(v analyze.Vuln) string {
	s := v.Summary
	if s == "" {
		s = "(no summary)"
	}
	if v.Informational != "" {
		s = "[" + v.Informational + "] " + s
	}
	return s
}

func sortedFlagCounts(m map[string]int) []string {
	var out []string
	for _, f := range analyze.AllFlags {
		if n := m[string(f)]; n > 0 && f != analyze.FlagVulnerable {
			out = append(out, fmt.Sprintf("%d %s", n, f))
		}
	}
	return out
}

// PolicyLabel says which policy failed and where it came from.
func PolicyLabel(d Data) string {
	label := "--fail-on " + d.Policy
	if d.PolicyFile != "" {
		label = "fail-on " + d.Policy + " in " + d.PolicyFile
	}
	if d.RuntimeOnly {
		if d.ScopeFile != "" {
			label += ", vulnerability-scope runtime in " + d.ScopeFile
		} else {
			label += " --vulnerability-scope runtime"
		}
	}
	return label
}
