// Package analyze enriches lockfile changes with vulnerability data and
// supply-chain risk signals.
package analyze

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/depsdev"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/inspect"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
	"github.com/abdulbaset-ks/depdelta/internal/registry"
	"github.com/abdulbaset-ks/depdelta/internal/typo"
)

// Flag is a risk signal on a change.
type Flag string

const (
	// FlagVulnerable: the change brings in a known vulnerability.
	FlagVulnerable Flag = "vulnerable"
	// FlagInstallScript: a new version runs scripts at install time and the
	// previous one did not.
	FlagInstallScript Flag = "install-script"
	// FlagRecent: the new version was published very recently. Most
	// malicious releases are caught and removed within days.
	FlagRecent Flag = "recent"
	// FlagLicenseChanged: the declared license differs from the previous version.
	FlagLicenseChanged Flag = "license-changed"
	// FlagDeprecated: the new version is marked deprecated by its registry.
	FlagDeprecated Flag = "deprecated"
	// FlagMajor: a major version bump, which may contain breaking changes.
	FlagMajor Flag = "major"
	// FlagMalicious: the new version's code does what malware does, in a
	// combination legitimate packages rarely show.
	FlagMalicious Flag = "malicious-code"
	// FlagSuspicious: the new version's code does something risky that
	// deserves a human look.
	FlagSuspicious Flag = "suspicious-code"
	// FlagNotInspected: code of a new version was not inspected, or not
	// all of it, so nothing says it is clean. Change.NotInspected has the
	// versions and reasons.
	FlagNotInspected Flag = "not-inspected"
	// FlagTyposquat: a new package whose name imitates a popular package.
	FlagTyposquat Flag = "typosquat"
	// FlagProvenanceLost: the previous version was published from CI with
	// provenance or trusted publishing, and the new one was not: a common
	// sign of a stolen publishing token.
	FlagProvenanceLost Flag = "provenance-lost"
	// FlagNewPublisher: the new version was published by a different
	// account than the previous one.
	FlagNewPublisher Flag = "new-publisher"
	// FlagLicenseDenied: the package's license is not accepted by the
	// licenses section of the repository config.
	FlagLicenseDenied Flag = "license-denied"
	// FlagNonRegistry: the change installs a package from a git
	// repository, a URL or a path outside the repository instead of the
	// registry. Nothing about such code is checked: no advisories, no
	// metadata, no code inspection. Also a registry package from a registry
	// that is neither the public one nor used by the lockfile before.
	FlagNonRegistry Flag = "non-registry"
	// FlagSourceChanged: a version that was there before now downloads from
	// another registry, or must hash to something else.
	FlagSourceChanged Flag = "source-changed"
)

// AllFlags lists every flag, in display order.
var AllFlags = []Flag{FlagMalicious, FlagVulnerable, FlagTyposquat, FlagSuspicious, FlagNotInspected, FlagProvenanceLost, FlagNonRegistry, FlagSourceChanged, FlagInstallScript,
	FlagRecent, FlagNewPublisher, FlagLicenseDenied, FlagLicenseChanged, FlagDeprecated, FlagMajor}

// Vuln is a vulnerability together with the versions it affects.
type Vuln struct {
	osv.Vuln
	Versions []string `json:"versions"`
	// Fix is the lowest fixed version above every affected version, when
	// one is known: the smallest upgrade that removes the flaw.
	Fix string `json:"fix,omitempty"`
	// Remedy says how to apply the fix, for vulnerabilities that are
	// present after the change (introduced or remaining).
	Remedy *Remedy `json:"remedy,omitempty"`
}

// Change is one package change with its findings.
type Change struct {
	Name string    `json:"name"`
	Kind diff.Kind `json:"kind"`
	From []string  `json:"from,omitempty"`
	To   []string  `json:"to,omitempty"`
	// Dev is true when the lockfile marks every new version as needed only
	// for development. False means runtime or unknown.
	Dev bool `json:"dev,omitempty"`
	// Introduced vulnerabilities affect a new version and did not affect
	// any version present before.
	Introduced []Vuln `json:"introduced_vulns,omitempty"`
	// Remaining vulnerabilities affect a new version but were already present.
	Remaining []Vuln `json:"remaining_vulns,omitempty"`
	// Resolved vulnerabilities affected a removed version and affect none
	// of the versions present after the change.
	Resolved        []Vuln     `json:"resolved_vulns,omitempty"`
	License         string     `json:"license,omitempty"`
	PreviousLicense string     `json:"previous_license,omitempty"`
	PublishedAt     *time.Time `json:"published_at,omitempty"`
	// Versions has the metadata of each new version when the change adds
	// more than one. The fields above are those of the newest.
	Versions []VersionInfo `json:"versions,omitempty"`
	// Inspection is the code inspection verdict of the new version, set
	// when it is not clean.
	Inspection *Inspection `json:"inspection,omitempty"`
	// NotInspected lists the new registry versions that code inspection was
	// asked for and could not, or not fully, do.
	NotInspected []NotInspected `json:"not_inspected,omitempty"`
	// Typosquat names the popular package a new package's name imitates.
	Typosquat *typo.Match `json:"typosquat,omitempty"`
	// Publisher and PreviousPublisher are the accounts that published the
	// new and previous versions, when the registry says (npm).
	Publisher         string `json:"publisher,omitempty"`
	PreviousPublisher string `json:"previous_publisher,omitempty"`
	// Sources are the non-registry sources the change brings in (git
	// repositories, URLs, paths), as the lockfile writes them; Host is
	// the host of the first one, empty for a local path. They come from
	// the change under review, so reports must escape them.
	Sources []string `json:"sources,omitempty"`
	Host    string   `json:"host,omitempty"`
	// SourceChanges say which registry packages come from another registry
	// than before, or have another digest. Registries new to the project are
	// in Sources too.
	SourceChanges []diff.SourceChange `json:"source_changes,omitempty"`
	// SourcesAllowed is true when the sources section of the repository
	// config allows every one of Sources, so the change is not flagged.
	SourcesAllowed bool   `json:"sources_allowed,omitempty"`
	Flags          []Flag `json:"flags,omitempty"`
	// Remedy is the one upgrade that removes the most of the package's
	// introduced and remaining vulnerabilities.
	Remedy *PackageFix `json:"remedy,omitempty"`
	// fixer recomputes Remedy for a subset of the vulnerabilities, after
	// ignore entries remove some.
	fixer func([]Vuln) *PackageFix
}

// VersionInfo is what the registry says about one new version, with the
// flags that follow from it.
type VersionInfo struct {
	Version         string     `json:"version"`
	License         string     `json:"license,omitempty"`
	PreviousLicense string     `json:"previous_license,omitempty"`
	PublishedAt     *time.Time `json:"published_at,omitempty"`
	Flags           []Flag     `json:"flags,omitempty"`
}

// HasFlag reports whether the version carries f.
func (v VersionInfo) HasFlag(f Flag) bool { return slices.Contains(v.Flags, f) }

// Inspection summarizes what code inspection found in a new version: the
// most alarming one when the change adds several.
type Inspection struct {
	Level   inspect.Level `json:"level"`
	Version string        `json:"version,omitempty"`
	Reasons []string      `json:"reasons"`
	// Findings are evidence, at most a few per change.
	Findings []inspect.Finding `json:"findings,omitempty"`
}

// HasFlag reports whether the change carries f.
func (c *Change) HasFlag(f Flag) bool {
	for _, x := range c.Flags {
		if x == f {
			return true
		}
	}
	return false
}

// File is the analysis of one lockfile.
type File struct {
	Path      string             `json:"path"`
	Format    lockfile.Format    `json:"format"`
	Ecosystem lockfile.Ecosystem `json:"ecosystem"`
	Changes   []Change           `json:"changes"`
	Warnings  []string           `json:"warnings,omitempty"`
}

// Result is the full analysis.
type Result struct {
	Files []File `json:"files"`
	// VulnsChecked and MetadataChecked say which network checks ran.
	VulnsChecked    bool `json:"vulns_checked"`
	MetadataChecked bool `json:"metadata_checked"`
	CodeInspected   bool `json:"code_inspected"`
	// Notes are problems that limited the analysis.
	Notes []string `json:"notes,omitempty"`
	// ConfigChanges say when the change itself adds, edits or deletes the
	// config that judged it. Reports show them first.
	ConfigChanges []string `json:"config_changes,omitempty"`
	// AgeUnchecked lists new versions whose publish date could not be looked
	// up because of an error. They fail a policy that lists FlagRecent.
	AgeUnchecked []string `json:"-"`
	// Unread lists changed lockfiles that could not be parsed. Nothing in
	// them was checked, so they fail every policy.
	Unread []string `json:"unread_lockfiles,omitempty"`
	// Ignored lists findings suppressed by the repository config.
	Ignored []Ignored `json:"ignored,omitempty"`
}

// Input is one lockfile before and after a change.
type Input struct {
	Before, After *lockfile.Lockfile
}

// Options configures Run.
type Options struct {
	// OSV, when set, enables vulnerability checks.
	OSV *osv.Client
	// DepsDev, when set, enables license, publish date and deprecation checks.
	DepsDev *depsdev.Client
	// MinAge flags new versions published less than this long ago. Zero disables.
	MinAge time.Duration
	// Registry, when set, enables code inspection of new versions.
	Registry *registry.Client
	// MaxInspect caps how many new versions are inspected (0 means 200).
	MaxInspect int
	// Now is the current time; tests override it.
	Now func() time.Time
}

type work struct {
	file   int
	change diff.Change
	// kept are versions present before and after.
	kept []lockfile.Package
}

// before lists the versions present before the change.
func (w work) before() []lockfile.Package {
	return append(append([]lockfile.Package{}, w.change.Gone...), w.kept...)
}

// Run analyzes every input.
func Run(ctx context.Context, inputs []Input, opts Options) (*Result, error) {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	res := &Result{VulnsChecked: opts.OSV != nil, MetadataChecked: opts.DepsDev != nil, CodeInspected: opts.Registry != nil}
	var all []work
	var tools []tool
	for i, in := range inputs {
		after := in.After
		tools = append(tools, tool{after.Tool, after.Path})
		res.Files = append(res.Files, File{
			Path:      after.Path,
			Format:    after.Format,
			Ecosystem: after.Ecosystem,
			Changes:   []Change{},
			Warnings:  after.Warnings, // only the state after the change matters
		})
		afterSet := map[string]lockfile.Package{}
		for _, p := range after.Packages {
			afterSet[p.Name+"@"+p.Version] = p
		}
		for _, c := range diff.Compute(in.Before, after) {
			w := work{file: i, change: c}
			for _, v := range c.From {
				if p, ok := afterSet[c.Name+"@"+v]; ok {
					w.kept = append(w.kept, p)
				}
			}
			all = append(all, w)
		}
	}

	// Vulnerabilities for every version that appears or disappears, and for
	// versions kept alongside them (so a flaw still present is not "resolved").
	// Packages from git, URLs or paths are never looked up by name: the
	// registry package of that name is not the code that is installed.
	var vulns map[string][]osv.Vuln
	if opts.OSV != nil {
		var q []lockfile.Package
		for _, w := range all {
			q = append(q, fromRegistry(w.change.New)...)
			q = append(q, fromRegistry(w.change.Gone)...)
			q = append(q, fromRegistry(w.kept)...)
		}
		var err error
		if vulns, err = opts.OSV.Query(ctx, uniq(q)); err != nil {
			return nil, err
		}
	}

	// Metadata for new versions and the ones they are compared with.
	var meta map[string]depsdev.Info
	if opts.DepsDev != nil {
		var q []lockfile.Package
		for _, w := range all {
			q = append(q, fromRegistry(w.change.New)...)
			for _, p := range w.change.New {
				if prev, ok := closestOlder(w.before(), p); ok {
					q = append(q, fromRegistry([]lockfile.Package{prev})...)
				}
			}
		}
		var failed int
		meta, failed = opts.DepsDev.Lookup(ctx, uniq(q))
		if failed > 0 {
			res.Notes = append(res.Notes, fmt.Sprintf("package metadata could not be fetched for %d package versions; license, age and deprecation checks may be incomplete", failed))
		}
	}

	var inspected map[string]*scanned
	if opts.Registry != nil {
		var notes []string
		inspected, notes = inspectAll(ctx, opts.Registry, all, opts.MaxInspect)
		res.Notes = append(res.Notes, notes...)
	}

	ages := &ageCheck{minAge: opts.MinAge, now: now(), meta: meta, inspected: inspected}
	verdictFailed := 0
	for _, w := range all {
		c := w.change
		out := Change{Name: c.Name, Kind: c.Kind, From: c.From, To: c.To, Dev: devOnly(c.New)}
		if vulns != nil {
			out.Introduced, out.Remaining, out.Resolved = classifyVulns(w, vulns)
			addRemedies(out.Introduced, c, tools[w.file])
			addRemedies(out.Remaining, c, tools[w.file])
			t := tools[w.file]
			out.fixer = func(vs []Vuln) *PackageFix { return packageFix(vs, c, t) }
			out.Remedy = out.fixer(append(append([]Vuln{}, out.Introduced...), out.Remaining...))
		}
		out.Sources = sources(c.New)
		if len(out.Sources) > 0 {
			out.Host = lockfile.SourceHost(out.Sources[0])
		}
		out.addSourceChanges(c.Sources)
		// A name only imitates a popular package to someone who installs
		// it from the registry, so check it when some new version comes
		// from there, even if another comes from somewhere else.
		if c.Kind == diff.Added && len(fromRegistry(c.New)) > 0 {
			if m, ok := typo.Check(c.Ecosystem, c.Name); ok {
				out.Typosquat = &m
			}
		}
		if inspected != nil {
			if !applyInspection(&out, w, inspected) {
				verdictFailed++
			}
		}
		enrich(&out, w, meta, ages)
		res.Files[w.file].Changes = append(res.Files[w.file].Changes, out)
	}
	if verdictFailed > 0 {
		what := fmt.Sprintf("%d changes, which have", verdictFailed)
		if verdictFailed == 1 {
			what = "1 change, which has"
		}
		res.Notes = append(res.Notes, "the code inspector failed to judge "+what+" no inspection verdict; please report this")
	}
	res.Notes = append(res.Notes, ages.notes()...)
	res.AgeUnchecked = ages.failed
	// Canceled lookups count as failed ones, so a run that was interrupted
	// looks like a complete one from here.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return res, nil
}

// devOnly reports whether there are new versions and the lockfile marks
// all of them as development-only.
func devOnly(pkgs []lockfile.Package) bool {
	for _, p := range pkgs {
		if !p.Dev {
			return false
		}
	}
	return len(pkgs) > 0
}

func classifyVulns(w work, vulns map[string][]osv.Vuln) (introduced, remaining, resolved []Vuln) {
	collect := func(pkgs []lockfile.Package) []Vuln {
		var out []Vuln
		for _, p := range fromRegistry(pkgs) {
			for _, v := range vulns[osv.Key(p)] {
				out = addVuln(out, v, p.Version)
			}
		}
		return out
	}
	newV := collect(w.change.New)
	goneV := collect(w.change.Gone)
	keptV := collect(w.kept)
	for _, v := range newV {
		if containsVuln(goneV, v) || containsVuln(keptV, v) {
			remaining = append(remaining, v)
		} else {
			introduced = append(introduced, v)
		}
	}
	// Advisories are only known for registry versions. When a new version
	// comes from git, a URL or a path, nobody checked it, so the old
	// version's advisories cannot be called resolved.
	unchecked := len(fromRegistry(w.change.New)) < len(w.change.New)
	for _, v := range goneV {
		if !unchecked && !containsVuln(newV, v) && !containsVuln(keptV, v) {
			resolved = append(resolved, v)
		}
	}
	sortVulns(introduced)
	sortVulns(remaining)
	sortVulns(resolved)
	return introduced, remaining, resolved
}

func enrich(out *Change, w work, meta map[string]depsdev.Info, ages *ageCheck) {
	c := w.change
	if out.Inspection != nil {
		if out.Inspection.Level == inspect.Malicious {
			out.Flags = append(out.Flags, FlagMalicious)
		} else {
			out.Flags = append(out.Flags, FlagSuspicious)
		}
	}
	if len(out.NotInspected) > 0 {
		out.Flags = append(out.Flags, FlagNotInspected)
	}
	if len(out.Introduced) > 0 {
		out.Flags = append(out.Flags, FlagVulnerable)
	}
	if out.Typosquat != nil {
		out.Flags = append(out.Flags, FlagTyposquat)
	}
	if len(out.Sources) > 0 {
		out.Flags = append(out.Flags, FlagNonRegistry)
	}
	// Install scripts: known from npm lockfiles.
	hadScript := false
	for _, p := range w.before() {
		hadScript = hadScript || p.InstallScript
	}
	for _, p := range c.New {
		if p.InstallScript && !hadScript {
			out.Flags = append(out.Flags, FlagInstallScript)
			break
		}
	}
	for i, p := range c.New {
		v := versionInfo(w, p, meta, ages)
		if i == 0 {
			out.License, out.PreviousLicense, out.PublishedAt = v.License, v.PreviousLicense, v.PublishedAt
		}
		if len(c.New) > 1 {
			out.Versions = append(out.Versions, v)
		}
		for _, f := range v.Flags {
			if !out.HasFlag(f) {
				out.Flags = append(out.Flags, f)
			}
		}
	}
	if c.Kind == diff.Upgraded && majorBump(c) {
		out.Flags = append(out.Flags, FlagMajor)
	}
	sortFlags(out.Flags)
}

func sortFlags(flags []Flag) {
	rank := func(f Flag) int {
		for i, x := range AllFlags {
			if x == f {
				return i
			}
		}
		return len(AllFlags)
	}
	sort.SliceStable(flags, func(i, j int) bool { return rank(flags[i]) < rank(flags[j]) })
}

// majorBump applies semver: the first non-zero component grew. Go modules
// are the exception: v0 promises nothing, and a real major upgrade (v2+)
// changes the module path, so only a v0 to v1 jump counts.
func majorBump(c diff.Change) bool {
	if c.Ecosystem == lockfile.Go {
		a, b := strings.TrimPrefix(c.From[0], "v"), strings.TrimPrefix(c.To[0], "v")
		ma, _, _ := strings.Cut(a, ".")
		mb, _, _ := strings.Cut(b, ".")
		return ma != mb && diff.CompareVersions(mb, ma) > 0
	}
	return diff.IsMajorBump(c.From[0], c.To[0])
}

// versionInfo judges the metadata of one new version. The license is compared
// with that of the closest older version, so that updating two major lines at
// once does not compare one with the other.
func versionInfo(w work, p lockfile.Package, meta map[string]depsdev.Info, ages *ageCheck) VersionInfo {
	// The registry package of that name is not what a git or URL source installs.
	lookup := func(p lockfile.Package) depsdev.Info {
		if p.Source != "" {
			return depsdev.Info{}
		}
		return meta[depsdev.Key(p)]
	}
	info := lookup(p)
	v := VersionInfo{Version: p.Version, License: license(p, info)}
	prev, ok := closestOlder(w.before(), p)
	if p.Source == "" && ages.check(&v, p, prev) {
		v.Flags = append(v.Flags, FlagRecent)
	}
	if ok {
		old := license(prev, lookup(prev))
		if v.License != "" && old != "" && normLicense(v.License) != normLicense(old) {
			v.PreviousLicense = old
			v.Flags = append(v.Flags, FlagLicenseChanged)
		}
	}
	if info.Deprecated {
		v.Flags = append(v.Flags, FlagDeprecated)
	}
	return v
}

// license prefers what the registry says (through deps.dev): the license
// field of a lockfile in a pull request is written by whoever made the
// change, and the license policy must not trust it over the registry. The
// lockfile's value is used when deps.dev has none (or is not asked).
func license(p lockfile.Package, info depsdev.Info) string {
	switch len(info.Licenses) {
	case 0:
	case 1:
		return info.Licenses[0]
	default:
		// Every listed license applies. Parenthesize each, since an entry
		// can be an OR expression and AND binds tighter than OR.
		parts := make([]string, len(info.Licenses))
		for i, l := range info.Licenses {
			parts[i] = l
			if strings.Contains(strings.ToUpper(l), " OR ") {
				parts[i] = "(" + l + ")"
			}
		}
		return strings.Join(parts, " AND ")
	}
	return p.License
}

// normLicense makes "MIT AND Apache-2.0" equal "(Apache-2.0 AND MIT)".
func normLicense(s string) string {
	s = strings.NewReplacer("(", " ", ")", " ").Replace(s)
	f := strings.Fields(strings.ToLower(s))
	sort.Strings(f)
	return strings.Join(f, " ")
}

func ids(v osv.Vuln) []string { return append([]string{v.ID}, v.Aliases...) }

func sameVuln(a, b osv.Vuln) bool {
	for _, x := range ids(a) {
		for _, y := range ids(b) {
			if x == y {
				return true
			}
		}
	}
	return false
}

func containsVuln(list []Vuln, v Vuln) bool {
	for _, x := range list {
		if sameVuln(x.Vuln, v.Vuln) {
			return true
		}
	}
	return false
}

func addVuln(list []Vuln, v osv.Vuln, version string) []Vuln {
	for i := range list {
		if sameVuln(list[i].Vuln, v) {
			if !contains(list[i].Versions, version) {
				list[i].Versions = append(list[i].Versions, version)
			}
			return list
		}
	}
	return append(list, Vuln{Vuln: v, Versions: []string{version}})
}

func sortVulns(v []Vuln) {
	for i := range v {
		computeFix(&v[i])
		sort.Slice(v[i].Fixed, func(a, b int) bool { return diff.CompareVersions(v[i].Fixed[a], v[i].Fixed[b]) < 0 })
	}
	sort.SliceStable(v, func(i, j int) bool {
		if v[i].Severity != v[j].Severity {
			return v[i].Severity > v[j].Severity
		}
		return v[i].ID < v[j].ID
	})
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// fromRegistry keeps the packages that come from their registry.
func fromRegistry(pkgs []lockfile.Package) []lockfile.Package {
	var out []lockfile.Package
	for _, p := range pkgs {
		if p.Source == "" {
			out = append(out, p)
		}
	}
	return out
}

// sources lists the distinct non-registry sources of pkgs.
func sources(pkgs []lockfile.Package) []string {
	var out []string
	for _, p := range pkgs {
		if p.Source != "" && !contains(out, p.Source) {
			out = append(out, p.Source)
		}
	}
	return out
}

func uniq(pkgs []lockfile.Package) []lockfile.Package {
	seen := map[string]bool{}
	var out []lockfile.Package
	for _, p := range pkgs {
		k := osv.Key(p)
		if !seen[k] {
			seen[k] = true
			out = append(out, p)
		}
	}
	return out
}
