package analyze

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
)

// Remedy tells how to remove a vulnerability from the lockfile.
type Remedy struct {
	// Version is the smallest version that fixes the flaw for the installed
	// version. Empty means no fixed version is published yet.
	Version string `json:"version,omitempty"`
	// Command applies the fix with the lockfile's tool. It is empty when
	// there is no fix or the tool cannot update the package in place.
	Command string `json:"command,omitempty"`
	// Hint says what else may be needed, such as editing a manifest, or
	// "no fixed version yet".
	Hint string `json:"hint,omitempty"`
	// Transitive is true when only other packages depend on this one.
	Transitive bool `json:"transitive,omitempty"`
}

// PackageFix is the one upgrade that removes the most of a package's
// vulnerabilities, so a reader gets one answer per package rather than one
// per advisory.
type PackageFix struct {
	Remedy
	// Fixes lists the vulnerabilities that Version removes.
	Fixes []string `json:"fixes,omitempty"`
	// Unfixed lists the ones still present at Version, or with no fix yet.
	Unfixed []string `json:"unfixed,omitempty"`
}

// tool is the program and path of the lockfile a change came from.
type tool struct {
	name lockfile.Tool
	path string
}

// computeFix sets the smallest fixed version that removes the flaw from
// every affected version. Upgrading all copies to the newest one's fix is
// enough, so the highest affected version decides.
func computeFix(v *Vuln) {
	highest := ""
	for _, ver := range v.Versions {
		if highest == "" || diff.CompareVersions(ver, highest) > 0 {
			highest = ver
		}
	}
	v.Fix = fixAbove(v.Vuln, highest)
}

// fixAbove returns the smallest fixed version newer than installed that no
// affected range covers, or "" when there is none. When ranges do not
// overlap this is the fix of the range that contains installed: any smaller
// fix above installed would have to start a range inside that one. With
// overlapping ranges it also skips fixes that another range still covers.
func fixAbove(v osv.Vuln, installed string) string {
	spans := affectedSpans(v.Ranges)
	candidates := fixedEvents(v.Ranges)
	if len(v.Ranges) == 0 {
		candidates = append(candidates, v.Fixed...) // no range detail: trust the list
	}
	sort.Slice(candidates, func(i, j int) bool { return diff.CompareVersions(candidates[i], candidates[j]) < 0 })
	for _, c := range candidates {
		if diff.CompareVersions(c, installed) > 0 && !covered(spans, c) {
			return c
		}
	}
	return ""
}

// span is an affected interval. An empty lo or hi means unbounded.
type span struct {
	lo, hi      string
	hiInclusive bool // last_affected rather than fixed
}

func (s span) contains(ver string) bool {
	if s.lo != "" && diff.CompareVersions(ver, s.lo) < 0 {
		return false
	}
	if s.hi == "" {
		return true
	}
	c := diff.CompareVersions(ver, s.hi)
	return c < 0 || (c == 0 && s.hiInclusive)
}

func covered(spans []span, ver string) bool {
	for _, s := range spans {
		if s.contains(ver) {
			return true
		}
	}
	return false
}

// affectedSpans turns OSV range events into intervals, following the OSV
// evaluation rules: events are taken in version order, an introduced event
// opens an interval and a fixed or last_affected event closes it. GIT
// ranges use commit hashes, which cannot be compared with versions.
func affectedSpans(ranges []osv.Range) []span {
	var out []span
	for _, r := range ranges {
		if r.Type == "GIT" {
			continue
		}
		events := append([]osv.Event{}, r.Events...)
		sort.SliceStable(events, func(i, j int) bool { return eventVersionLess(events[i], events[j]) })
		open, lo := false, ""
		for _, e := range events {
			switch e.Kind {
			case "introduced":
				if !open {
					open, lo = true, e.Version
					if lo == "0" {
						lo = ""
					}
				}
			case "fixed", "last_affected":
				if open {
					out = append(out, span{lo: lo, hi: e.Version, hiInclusive: e.Kind == "last_affected"})
					open = false
				}
			}
		}
		if open {
			out = append(out, span{lo: lo})
		}
	}
	return out
}

// eventVersionLess orders events by version; "introduced: 0" means the very
// first version.
func eventVersionLess(a, b osv.Event) bool {
	if a.Version == "0" || b.Version == "0" {
		return a.Version == "0" && b.Version != "0"
	}
	return diff.CompareVersions(a.Version, b.Version) < 0
}

func fixedEvents(ranges []osv.Range) []string {
	var out []string
	for _, r := range ranges {
		if r.Type == "GIT" {
			continue
		}
		for _, e := range r.Events {
			if e.Kind == "fixed" {
				out = append(out, e.Version)
			}
		}
	}
	return out
}

// packageFix picks the smallest version that removes the most of vs (the
// vulnerabilities left after a change) and the command that applies it.
// It returns nil when vs is empty.
func packageFix(vs []Vuln, c diff.Change, t tool) *PackageFix {
	if len(vs) == 0 {
		return nil
	}
	var candidates, affected []string
	for _, v := range vs {
		// Every fix any flaw has is a candidate, not only each one's
		// smallest: a later fix of one range can be the version that
		// removes them all.
		cands := fixedEvents(v.Ranges)
		if len(v.Ranges) == 0 || v.Fix != "" {
			cands = append(cands, v.Fix)
		}
		if len(v.Ranges) == 0 {
			cands = append(cands, v.Fixed...)
		}
		for _, x := range cands {
			if x != "" && !contains(candidates, x) {
				candidates = append(candidates, x)
			}
		}
		for _, ver := range v.Versions {
			if !contains(affected, ver) {
				affected = append(affected, ver)
			}
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return diff.CompareVersions(candidates[i], candidates[j]) < 0 })
	best, bestCount := "", 0
	for _, cand := range candidates {
		n := 0
		for _, v := range vs {
			if fixedAt(v, cand) {
				n++
			}
		}
		if n > bestCount {
			best, bestCount = cand, n
		}
	}
	pf := &PackageFix{}
	for _, v := range vs {
		if best != "" && fixedAt(v, best) {
			pf.Fixes = append(pf.Fixes, v.ID)
		} else {
			pf.Unfixed = append(pf.Unfixed, v.ID)
		}
	}
	pf.Remedy = *remedy(Vuln{Versions: affected, Fix: best}, c, t)
	return pf
}

// fixedAt reports whether upgrading every affected copy of a package to
// target removes v.
func fixedAt(v Vuln, target string) bool {
	if v.Fix == "" || diff.CompareVersions(target, highestVersion(v.Versions)) <= 0 {
		return false
	}
	if len(v.Ranges) == 0 {
		return diff.CompareVersions(target, v.Fix) >= 0 // no range detail: trust the fix
	}
	return !covered(affectedSpans(v.Ranges), target)
}

// addRemedies sets a remedy on each vulnerability left after a change.
func addRemedies(vs []Vuln, c diff.Change, t tool) {
	for i := range vs {
		vs[i].Remedy = remedy(vs[i], c, t)
	}
}

func remedy(v Vuln, c diff.Change, t tool) *Remedy {
	r := &Remedy{Version: v.Fix, Transitive: transitive(c, v.Versions)}
	if r.Version == "" {
		r.Hint = "no fixed version yet"
		return r
	}
	if t.name == lockfile.ToolGo && !strings.HasPrefix(r.Version, "v") {
		r.Version = "v" + r.Version // OSV drops the v that Go versions carry
	}
	// Names come from the lockfile under review, so a hostile one must
	// not turn into a shell command a reader pastes.
	if !safeArg.MatchString(c.Name) || !safeArg.MatchString(r.Version) {
		r.Hint = "no command shown: the package name or version has unexpected characters"
		return r
	}
	installed := highestVersion(v.Versions)
	r.Command, r.Hint = command(t, c.Name, r.Version, installed, r.Transitive, len(c.To) > 1)
	if len(v.Versions) > 1 && r.Command != "" {
		// The command moves one copy; the others stay where they are.
		vs := append([]string(nil), v.Versions...)
		sort.Slice(vs, func(i, j int) bool { return diff.CompareVersions(vs[i], vs[j]) < 0 })
		note := fmt.Sprintf("%d affected copies are installed (%s) and the command updates one; check the others after running it", len(vs), strings.Join(vs, ", "))
		if r.Hint != "" {
			r.Hint += "; " + note
		} else {
			r.Hint = note
		}
	}
	return r
}

// safeArg matches package names and versions that are safe to show in a
// shell command without quoting: no spaces, quotes or shell syntax, and no
// leading dash that a tool would read as an option.
// The colon is for Maven names (group:artifact); it has no meaning to a shell.
var safeArg = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9@._/~+:-]*$`)

// transitive reports whether every affected new version is known to be
// only a dependency of other packages.
func transitive(c diff.Change, affected []string) bool {
	found := false
	for _, p := range c.New {
		if !contains(affected, p.Version) {
			continue
		}
		if !p.Transitive {
			return false
		}
		found = true
	}
	return found
}

func highestVersion(vs []string) string {
	h := ""
	for _, v := range vs {
		if h == "" || diff.CompareVersions(v, h) > 0 {
			h = v
		}
	}
	return h
}

// command returns the command that applies a fix with the lockfile's tool,
// and a hint for what it may not cover. installed and several are used by
// Cargo, which needs name@version when a crate is locked more than once.
func command(t tool, name, ver, installed string, transitive, several bool) (cmd, hint string) {
	override := func(field string) string {
		return fmt.Sprintf("if the packages that depend on it do not allow %s yet, add %s entry for %s to package.json", ver, field, name)
	}
	switch t.name {
	case lockfile.ToolNpm:
		if transitive {
			return "npm update " + name, override(`an "overrides"`)
		}
		return "npm install " + name + "@" + ver, ""
	case lockfile.ToolYarn:
		if transitive {
			return "", fmt.Sprintf(`Yarn 1 cannot update it in place: add a "resolutions" entry for %s@%s to package.json, then run yarn install`, name, ver)
		}
		return "yarn upgrade " + name + "@" + ver, ""
	case lockfile.ToolYarnBerry:
		if transitive {
			return "yarn up -R " + name, override(`a "resolutions"`)
		}
		return "yarn up " + name + "@" + ver, ""
	case lockfile.ToolPnpm:
		if transitive {
			// Without --depth, pnpm update only looks at direct dependencies.
			return "pnpm update --depth Infinity " + name, override(`a "pnpm.overrides"`)
		}
		return "pnpm update " + name + "@" + ver, ""
	case lockfile.ToolPip:
		return fmt.Sprintf(`pip install "%s>=%s"`, name, ver), fmt.Sprintf("then change the pin in %s to %s==%s", t.path, name, ver)
	case lockfile.ToolPipenv:
		return "pipenv update " + name, fmt.Sprintf("if the Pipfile does not allow %s, change its requirement first", ver)
	case lockfile.ToolPoetry:
		return "poetry update " + name, fmt.Sprintf("if pyproject.toml does not allow %s, run poetry add %s@^%s instead", ver, name, ver)
	case lockfile.ToolUv:
		return "uv lock --upgrade-package " + name + "==" + ver, ""
	case lockfile.ToolGo:
		return "go get " + name + "@" + ver, ""
	case lockfile.ToolCargo:
		pkg := name
		if several && safeArg.MatchString(installed) {
			pkg = name + "@" + installed
		}
		return "cargo update -p " + pkg + " --precise " + ver, ""
	case lockfile.ToolBun:
		if transitive {
			return "bun update " + name, override(`an "overrides"`)
		}
		return "bun add " + name + "@" + ver, ""
	case lockfile.ToolBundler:
		return "bundle update --conservative " + name, fmt.Sprintf("if the Gemfile does not allow %s, change its requirement first", ver)
	case lockfile.ToolComposer:
		return "composer update " + name + " --with-dependencies", fmt.Sprintf("if composer.json does not allow %s, run composer require %s:^%s instead", ver, name, ver)
	case lockfile.ToolNuGet:
		if transitive {
			return "dotnet add package " + name + " --version " + ver, "this adds a direct reference that lifts the transitive version; with central package management, set the version in Directory.Packages.props instead"
		}
		return "dotnet add package " + name + " --version " + ver, ""
	case lockfile.ToolGradle:
		return "./gradlew dependencies --write-locks", fmt.Sprintf("first change the version of %s to %s in the build file (or add a dependency constraint)", name, ver)
	}
	return "", ""
}
