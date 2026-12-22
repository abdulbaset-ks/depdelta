package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/inspect"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
	"github.com/abdulbaset-ks/depdelta/internal/version"
)

// SARIF output follows the OASIS SARIF 2.1.0 standard, in the subset that
// GitHub Code Scanning reads:
// https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	toolURI      = "https://github.com/abdulbaset-ks/depdelta"
	rulesURI     = toolURI + "/blob/main/docs/sarif.md#rules"
	// fingerprintKey names depdelta's partial fingerprint. Bump the suffix
	// only if the fingerprint input changes, since that reopens every alert.
	fingerprintKey = "depdelta/v1"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Results     []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	HelpURI              string         `json:"helpUri,omitempty"`
	Help                 sarifText      `json:"help"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool                `json:"executionSuccessful"`
	Notifications       []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// flagRule describes how a supply-chain flag appears in Code Scanning.
// A security severity makes GitHub treat the rule as a security alert.
type flagRule struct {
	name, short, full string
	level             string
	securitySeverity  string // empty: not a security rule
	tags              []string
}

var flagRules = map[analyze.Flag]flagRule{
	analyze.FlagMalicious: {"MaliciousCode", "New package code looks malicious",
		"The new version's code combines behaviors seen in malware, such as an install script that collects secrets and sends them out. Do not install it before reviewing the code.",
		"error", "9.0", []string{"security", "supply-chain", "malware"}},
	analyze.FlagTyposquat: {"Typosquat", "New package name imitates a popular package",
		"A newly added package has a name very close to a popular package, a common way to trick people into installing malware.",
		"error", "8.0", []string{"security", "supply-chain"}},
	analyze.FlagProvenanceLost: {"ProvenanceLost", "Published without the provenance the previous version had",
		"The previous version was published from CI with provenance or trusted publishing and the new one was not, a common sign of a stolen publishing token.",
		"warning", "7.0", []string{"security", "supply-chain"}},
	analyze.FlagSuspicious: {"SuspiciousCode", "New package code does something risky",
		"The new version's code does something risky that deserves a human look, such as running a downloaded file or decoding a hidden payload.",
		"warning", "5.0", []string{"security", "supply-chain"}},
	analyze.FlagNotInspected: {"NotInspected", "New package code was not fully inspected",
		"A new version's code could not be inspected, or not all of it: for example the archive is too large, damaged or could not be downloaded, or the change adds more packages than depdelta inspects in one run. Nothing says that it is clean, so review it by hand.",
		"warning", "5.0", []string{"security", "supply-chain"}},
	analyze.FlagSourceChanged: {"SourceChanged", "Same version, different download",
		"A package kept its version, but the lockfile now downloads it from another registry or expects another digest. A published version does not change, so find out why before you install it.",
		"warning", "7.0", []string{"security", "supply-chain"}},
	analyze.FlagNonRegistry: {"NonRegistrySource", "Package installed from outside the registry",
		"A new or changed package comes from a git repository, a URL, a local archive or a folder outside the repository instead of the package registry. Such code skips every registry check (advisories, metadata, code inspection), and npm and pnpm now block these sources by default. Review the source, or allow trusted ones in the sources section of .depdelta.yml.",
		"warning", "5.0", []string{"security", "supply-chain"}},
	analyze.FlagNewPublisher: {"NewPublisher", "Published by a different account",
		"The new version was published by a different registry account than the previous one.",
		"note", "3.0", []string{"security", "supply-chain"}},
	analyze.FlagInstallScript: {"InstallScript", "Package runs an install script",
		"A new or updated package runs a script at install time, which can execute any code on developer machines and in CI.",
		"note", "3.0", []string{"security", "supply-chain"}},
	analyze.FlagRecent: {"RecentRelease", "Version published very recently",
		"The new version was published within the --min-age window, or is public but too new for deps.dev to know. Most malicious releases are found and removed within days.",
		"note", "2.0", []string{"security", "supply-chain"}},
	analyze.FlagLicenseDenied: {"LicenseDenied", "License not accepted by the repository config",
		"A new or updated package has a license that the licenses section of .depdelta.yml does not accept.",
		"warning", "", []string{"license"}},
	analyze.FlagLicenseChanged: {"LicenseChanged", "License changed",
		"The declared license differs from the previous version.",
		"note", "", []string{"license"}},
	analyze.FlagDeprecated: {"Deprecated", "Version is deprecated",
		"The new version is marked deprecated by its maintainers.",
		"note", "", []string{"maintenance"}},
}

// SARIF writes the report as SARIF 2.1.0 for GitHub Code Scanning. It lists
// what the change introduces: new vulnerabilities and supply-chain flags.
// Vulnerabilities that were already present and major version bumps are
// left out, as in --fail-on.
func SARIF(w io.Writer, d Data) error {
	b := newSARIFBuilder()
	for _, f := range d.Result.Files {
		for _, c := range f.Changes {
			for _, v := range c.Introduced {
				b.addVuln(f, c, v, d)
			}
			for _, fl := range analyze.AllFlags {
				if _, ok := flagRules[fl]; ok && c.HasFlag(fl) {
					b.addFlag(f, c, fl, d)
				}
			}
		}
	}
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name: "depdelta", Version: version.Version, InformationURI: toolURI, Rules: b.rules,
		}},
		Results: b.results,
	}
	// Problems that limited the analysis are worth seeing next to the alerts.
	if notes := append(append([]string{}, d.Result.ConfigChanges...), d.Result.Notes...); len(notes) > 0 {
		inv := sarifInvocation{ExecutionSuccessful: true}
		for _, n := range notes {
			inv.Notifications = append(inv.Notifications, sarifNotification{Level: "warning", Message: sarifText{inspect.Sanitize(n)}})
		}
		run.Invocations = []sarifInvocation{inv}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: sarifVersion, Runs: []sarifRun{run}})
}

type sarifBuilder struct {
	rules   []sarifRule
	index   map[string]int
	results []sarifResult
}

func newSARIFBuilder() *sarifBuilder {
	// Empty slices, not nil: the schema wants arrays.
	return &sarifBuilder{rules: []sarifRule{}, index: map[string]int{}, results: []sarifResult{}}
}

// rule returns the index of a rule, adding it the first time it is seen.
func (b *sarifBuilder) rule(r sarifRule) int {
	if i, ok := b.index[r.ID]; ok {
		return i
	}
	b.index[r.ID] = len(b.rules)
	b.rules = append(b.rules, r)
	return len(b.rules) - 1
}

func (b *sarifBuilder) addVuln(f analyze.File, c analyze.Change, v analyze.Vuln, d Data) {
	level := vulnLevel(v.Severity)
	title := inspect.Sanitize(vulnTitle(v))
	props := map[string]any{"tags": []string{"security", "vulnerability", strings.ToLower(string(f.Ecosystem))}}
	if s := securitySeverity(v); s != "" {
		props["security-severity"] = s
	}
	// The rule is shared by every package the advisory affects, so its
	// help says nothing about one package; the result message does.
	help := fmt.Sprintf("%s: %s. Severity: %s.", v.ID, title, v.Severity)
	if len(v.Aliases) > 0 {
		help += " Also known as " + strings.Join(v.Aliases, ", ") + "."
	}
	if v.URL != "" {
		help += " Details: " + v.URL
	}
	i := b.rule(sarifRule{
		ID:                   v.ID,
		Name:                 "Vulnerability",
		ShortDescription:     sarifText{inspect.Sanitize(v.ID + ": " + title)},
		FullDescription:      sarifText{title},
		HelpURI:              v.URL,
		Help:                 sarifText{inspect.Sanitize(help)},
		DefaultConfiguration: sarifConfig{level},
		Properties:           props,
	})
	msg := fmt.Sprintf("%s introduces %s (%s): %s (%s)", pkgLabel(c), v.ID, v.Severity, title, fixedNote(v))
	if fix := remedyNote(v); fix != "" {
		msg += "; " + fix
		if hint := remedyHint(v); hint != "" {
			msg += " (" + hint + ")"
		}
	}
	if d.uncounted(c) {
		msg += ". Not counted toward the policy: " + uncountedNote
	}
	b.result(i, level, msg, f, c)
}

func (b *sarifBuilder) addFlag(f analyze.File, c analyze.Change, fl analyze.Flag, d Data) {
	fr := flagRules[fl]
	props := map[string]any{"tags": fr.tags}
	if fr.securitySeverity != "" {
		props["security-severity"] = fr.securitySeverity
	}
	i := b.rule(sarifRule{
		ID:                   string(fl),
		Name:                 fr.name,
		ShortDescription:     sarifText{fr.short},
		FullDescription:      sarifText{fr.full},
		HelpURI:              rulesURI,
		Help:                 sarifText{fr.full},
		DefaultConfiguration: sarifConfig{fr.level},
		Properties:           props,
	})
	msg := pkgLabel(c) + ": " + flagNote(c, fl, d.Now)
	if ev := evidenceLines(c, 3); len(ev) > 0 && (fl == analyze.FlagMalicious || fl == analyze.FlagSuspicious) {
		msg += ". Evidence: " + strings.Join(ev, "; ")
	}
	b.result(i, fr.level, msg, f, c)
}

// result adds one alert on the lockfile. depdelta does not track lines, so
// the alert points at line 1 and the message names the package.
func (b *sarifBuilder) result(rule int, level, msg string, f analyze.File, c analyze.Change) {
	id := b.rules[rule].ID
	props := map[string]any{"package": inspect.Sanitize(c.Name), "ecosystem": string(f.Ecosystem), "change": string(c.Kind)}
	if c.Dev {
		props["dev"] = true
	}
	if len(c.Sources) > 0 {
		srcs := make([]string, len(c.Sources))
		for i, s := range c.Sources {
			srcs[i] = inspect.Sanitize(s)
		}
		props["sources"] = srcs
	}
	if len(c.To) > 0 {
		vs := make([]string, len(c.To))
		for i, v := range c.To {
			vs[i] = inspect.Sanitize(v)
		}
		props["versions"] = vs
	}
	b.results = append(b.results, sarifResult{
		RuleID:    id,
		RuleIndex: rule,
		Level:     level,
		Message:   sarifText{inspect.Sanitize(msg)},
		Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
			ArtifactLocation: sarifArtifact{URI: sarifURI(f.Path)},
			Region:           sarifRegion{StartLine: 1},
		}}},
		PartialFingerprints: map[string]string{fingerprintKey: fingerprint(id, f.Path, c.Name)},
		Properties:          props,
	})
}

// fingerprint identifies an alert across runs. It leaves out versions and
// line numbers, so pushing another commit to a pull request, or bumping
// the package again, keeps the same alert instead of opening a new one.
func fingerprint(rule, path, pkg string) string {
	sum := sha256.Sum256([]byte(rule + "\x00" + slashPath(path) + "\x00" + pkg))
	return hex.EncodeToString(sum[:16])
}

// slashPath writes a lockfile path with forward slashes on every OS.
func slashPath(path string) string {
	return strings.TrimPrefix(strings.ReplaceAll(path, `\`, "/"), "./")
}

// sarifURI turns a lockfile path into the relative URI Code Scanning
// expects. Each segment is percent-encoded, so a directory named like
// "a #b" or "x%20y" (chosen by whoever wrote the change) still points at
// the right file instead of being read as a fragment or an escape.
func sarifURI(path string) string {
	parts := strings.Split(slashPath(path), "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func pkgLabel(c analyze.Change) string {
	if c.Dev {
		return fmt.Sprintf("%s %s (%s, dev dependency)", c.Name, versions(c), c.Kind)
	}
	return fmt.Sprintf("%s %s (%s)", c.Name, versions(c), c.Kind)
}

// vulnLevel maps a severity to a SARIF level. Unknown is a warning, not a
// note, because unknown is not the same as harmless.
func vulnLevel(s osv.Severity) string {
	switch s {
	case osv.Critical, osv.High:
		return "error"
	case osv.Low:
		return "note"
	}
	return "warning"
}

// securitySeverity is the CVSS score GitHub uses to rank security alerts.
// Without a score, a value in the middle of the severity's CVSS band keeps
// the ranking consistent with the advisory's own rating.
func securitySeverity(v analyze.Vuln) string {
	if v.Score > 0 {
		return fmt.Sprintf("%.1f", v.Score)
	}
	switch v.Severity {
	case osv.Critical:
		return "9.5"
	case osv.High:
		return "8.0"
	case osv.Moderate:
		return "5.5"
	case osv.Low:
		return "2.0"
	}
	return ""
}
