package lockfile

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

// ---- requirements.txt ----

var pinnedReq = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?===?([A-Za-z0-9][A-Za-z0-9._+!-]*)$`)

func parseRequirements(data []byte) ([]Package, []string, error) {
	var pkgs []Package
	unpinned, other := 0, 0
	var logical []string
	cur := ""
	for _, l := range lines(data) {
		if strings.HasSuffix(l, `\`) {
			cur += strings.TrimSuffix(l, `\`) + " "
			continue
		}
		logical = append(logical, cur+l)
		cur = ""
	}
	if cur != "" {
		logical = append(logical, cur)
	}
	for _, l := range logical {
		l = stripComment(l)
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if strings.HasPrefix(l, "-") {
			if hasAnyPrefix(l, "-r", "--requirement", "-c", "--constraint", "-e", "--editable") {
				other++
			}
			continue // pip options such as --index-url
		}
		if i := strings.Index(l, ";"); i >= 0 {
			l = l[:i] // environment marker
		}
		if i := strings.Index(l, " --"); i >= 0 {
			l = l[:i] // per-requirement options such as --hash
		}
		if strings.Contains(l, "://") || strings.Contains(l, " @ ") {
			other++ // direct URL reference
			continue
		}
		l = strings.Join(strings.Fields(l), "")
		m := pinnedReq.FindStringSubmatch(l)
		if m == nil {
			unpinned++
			continue
		}
		pkgs = append(pkgs, Package{Name: normalizePyPI(m[1]), Version: m[3]})
	}
	var warnings []string
	if unpinned > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s without an exact == pin", plural(unpinned, "requirement")))
	}
	if other > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s (includes, editable installs or direct URLs)", plural(other, "line")))
	}
	return pkgs, warnings, nil
}

// stripComment removes a "#" comment that starts a line or follows whitespace.
func stripComment(l string) string {
	for i := 0; i < len(l); i++ {
		if l[i] == '#' && (i == 0 || l[i-1] == ' ' || l[i-1] == '\t') {
			return l[:i]
		}
	}
	return l
}

// ---- Pipfile.lock ----

func parsePipfile(data []byte) ([]Package, []string, error) {
	var lock map[string]json.RawMessage
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid Pipfile.lock JSON: %w", err)
	}
	var pkgs []Package
	skipped := 0
	for _, section := range []string{"default", "develop"} {
		raw, ok := lock[section]
		if !ok {
			continue
		}
		var deps map[string]struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(raw, &deps); err != nil {
			return nil, nil, fmt.Errorf("invalid %q section: %w", section, err)
		}
		for name, d := range deps {
			v, ok := strings.CutPrefix(d.Version, "==")
			if !ok || v == "" {
				skipped++
				continue
			}
			// "develop" holds the [dev-packages]; one also in "default" is
			// needed at runtime, which dedupe settles.
			pkgs = append(pkgs, Package{Name: normalizePyPI(name), Version: strings.TrimPrefix(v, "="), Dev: section == "develop"})
		}
	}
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s without a pinned version (git, path or editable)", plural(skipped, "package")))
	}
	return pkgs, warnings, nil
}

// ---- poetry.lock ----

func parsePoetry(data []byte) ([]Package, []string, error) {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			// Category (Poetry before 1.5) is "main" or "dev"; Groups
			// (Poetry 2) lists the dependency groups that need the package.
			Category string   `toml:"category"`
			Groups   []string `toml:"groups"`
			Source   struct {
				Type string `toml:"type"`
			} `toml:"source"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid poetry.lock: %w", err)
	}
	var pkgs []Package
	skipped := 0
	for _, p := range lock.Package {
		switch p.Source.Type {
		case "", "legacy":
			pkgs = append(pkgs, Package{Name: normalizePyPI(p.Name), Version: p.Version, Dev: poetryDev(p.Category, p.Groups)})
		default: // directory, file, url or git
			skipped++
		}
	}
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s not installed from a package index", plural(skipped, "package")))
	}
	return pkgs, warnings, nil
}

// poetryDev reports whether a poetry.lock entry is needed only outside the
// main group: category "dev" in old lockfiles, or a groups list without
// "main" in new ones. Anything else (both missing, or "main" present)
// counts as runtime.
func poetryDev(category string, groups []string) bool {
	if len(groups) > 0 {
		for _, g := range groups {
			if g == "main" {
				return false
			}
		}
		return true
	}
	return category == "dev"
}

// ---- uv.lock ----

type uvDep struct {
	Name string `toml:"name"`
	// Version is set when the lockfile holds more than one version of
	// the dependency.
	Version string `toml:"version"`
}

type uvPackage struct {
	Name    string         `toml:"name"`
	Version string         `toml:"version"`
	Source  map[string]any `toml:"source"`
	// The project's own entries list its direct dependencies.
	Dependencies         []uvDep            `toml:"dependencies"`
	OptionalDependencies map[string][]uvDep `toml:"optional-dependencies"`
	DevDependencies      map[string][]uvDep `toml:"dev-dependencies"`
}

// local reports whether the entry is a project of the workspace itself.
func (p uvPackage) local() bool { return hasAnyKey(p.Source, "virtual", "editable") }

func parseUv(data []byte) ([]Package, []string, error) {
	var lock struct {
		Package []uvPackage `toml:"package"`
	}
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid uv.lock: %w", err)
	}
	var pkgs []Package
	var direct map[string]bool
	skipped := 0
	for _, p := range lock.Package {
		if p.local() {
			if direct == nil {
				direct = map[string]bool{}
			}
			groups := [][]uvDep{p.Dependencies}
			for _, g := range p.OptionalDependencies {
				groups = append(groups, g)
			}
			for _, g := range p.DevDependencies {
				groups = append(groups, g)
			}
			for _, g := range groups {
				for _, d := range g {
					direct[normalizePyPI(d.Name)] = true
				}
			}
		}
		if _, ok := p.Source["registry"]; !ok || p.Version == "" {
			if !hasAnyKey(p.Source, "virtual", "editable", "directory", "path") {
				skipped++ // git or URL source; local projects are not counted
			}
			continue
		}
		pkgs = append(pkgs, Package{Name: normalizePyPI(p.Name), Version: p.Version})
	}
	markTransitive(pkgs, direct)
	markUvDev(pkgs, lock.Package)
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s installed from git or a URL", plural(skipped, "package")))
	}
	return pkgs, warnings, nil
}

// markUvDev marks the packages that only the workspace projects' dev
// dependency groups need. It walks the dependency graph twice: from the
// projects' dependencies and extras, and from their dev groups. A package
// the second walk reaches and the first does not is dev-only. Extras of
// every package are followed, so the runtime walk may reach more than is
// installed, never less. If a runtime dependency names a package the
// lockfile does not hold, the graph is incomplete and nothing is marked.
func markUvDev(pkgs []Package, entries []uvPackage) {
	byName := map[string][]int{}
	for i, e := range entries {
		n := normalizePyPI(e.Name)
		byName[n] = append(byName[n], i)
	}
	walk := func(roots []uvDep) (map[int]bool, bool) {
		seen := map[int]bool{}
		complete := true
		queue := roots
		for len(queue) > 0 {
			d := queue[0]
			queue = queue[1:]
			found := false
			for _, i := range byName[normalizePyPI(d.Name)] {
				if d.Version != "" && entries[i].Version != d.Version {
					continue
				}
				found = true
				if seen[i] {
					continue
				}
				seen[i] = true
				queue = append(queue, entries[i].Dependencies...)
				for _, g := range entries[i].OptionalDependencies {
					queue = append(queue, g...)
				}
			}
			complete = complete && found
		}
		return seen, complete
	}
	var runtimeRoots, devRoots []uvDep
	for _, e := range entries {
		if !e.local() {
			continue
		}
		runtimeRoots = append(runtimeRoots, uvDep{Name: e.Name, Version: e.Version})
		for _, g := range e.DevDependencies {
			devRoots = append(devRoots, g...)
		}
	}
	if len(devRoots) == 0 {
		return
	}
	runtime, complete := walk(runtimeRoots)
	if !complete {
		return
	}
	dev, _ := walk(devRoots)
	devOnly := map[string]bool{}
	for i := range dev {
		if !runtime[i] {
			devOnly[normalizePyPI(entries[i].Name)+"@"+entries[i].Version] = true
		}
	}
	for i := range pkgs {
		pkgs[i].Dev = devOnly[pkgs[i].Name+"@"+pkgs[i].Version]
	}
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}
