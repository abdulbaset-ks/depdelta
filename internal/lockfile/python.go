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
	var cur strings.Builder // a line continued so far
	for _, l := range lines(data) {
		if head, ok := strings.CutSuffix(l, `\`); ok {
			cur.WriteString(head + " ")
			continue
		}
		logical = append(logical, cur.String()+l)
		cur.Reset()
	}
	if cur.Len() > 0 {
		logical = append(logical, cur.String())
	}
	for _, l := range logical {
		l = stripComment(l)
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if target, ok := editableTarget(l); ok {
			if p, ok := pipDirect("", target); ok {
				pkgs = append(pkgs, p)
			} else {
				other++
			}
			continue
		}
		if strings.HasPrefix(l, "-") {
			if hasAnyPrefix(l, "-r", "--requirement", "-c", "--constraint") {
				other++
			}
			continue // pip options such as --index-url
		}
		if i := strings.Index(l, " --"); i >= 0 {
			l = l[:i] // per-requirement options such as --hash
		}
		if i := strings.Index(l, ";"); i >= 0 && !strings.Contains(l, "://") {
			l = l[:i] // environment marker
		} else if i := strings.Index(l, " ;"); i >= 0 {
			l = l[:i] // a marker after a URL must follow a space
		}
		l = strings.TrimSpace(l)
		if name, ref, ok := strings.Cut(l, "@"); ok && strings.Contains(ref, ":") || strings.Contains(l, "://") || hasAnyPrefix(l, ".", "/") {
			// A direct reference: "name @ URL", a bare URL or a local path.
			if !ok || strings.Contains(name, "://") || hasAnyPrefix(l, ".", "/") {
				name, ref = "", l
			}
			if p, ok := pipDirect(strings.TrimSpace(name), strings.TrimSpace(ref)); ok {
				pkgs = append(pkgs, p)
			} else {
				other++
			}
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
		warnings = append(warnings, fmt.Sprintf("skipped %s (includes, or references without a package name)", plural(other, "line")))
	}
	return pkgs, warnings, nil
}

// editableTarget returns what an editable install line (-e, --editable)
// points at.
func editableTarget(l string) (string, bool) {
	for _, opt := range []string{"--editable=", "--editable ", "-e ", "-e"} {
		if rest, ok := strings.CutPrefix(l, opt); ok {
			if i := strings.Index(rest, " --"); i >= 0 {
				rest = rest[:i]
			}
			return strings.TrimSpace(rest), strings.TrimSpace(rest) != ""
		}
	}
	return "", false
}

// pipDirect reads a direct reference: a VCS URL ("git+https://host/x.git@<rev>"),
// an archive URL or a local path. Without a name ("name @ URL"), the name
// comes from "#egg=name", or from an archive's file name.
func pipDirect(name, ref string) (Package, bool) {
	ref, frag, _ := strings.Cut(ref, "#")
	for _, kv := range strings.Split(frag, "&") {
		if egg, ok := strings.CutPrefix(kv, "egg="); ok && name == "" {
			name = egg
		}
	}
	if i := strings.Index(name, "["); i >= 0 {
		name = name[:i] // extras
	}
	var p Package
	switch {
	case hasAnyPrefix(ref, "git+", "hg+", "svn+", "bzr+"):
		// The revision follows the last "@" in the path: url@rev.
		repo, rev := ref, ""
		if scheme := strings.Index(ref, "://"); scheme >= 0 {
			if at := strings.LastIndex(ref, "@"); at > scheme+3 && !strings.Contains(ref[at:], "/") {
				repo, rev = ref[:at], ref[at+1:]
			}
		}
		if !strings.HasPrefix(ref, "git+") {
			repo = "git+" + repo // the same description for every VCS
		}
		p.Source, p.Version = gitSource(repo, rev)
	case hasAnyPrefix(ref, "http://", "https://"):
		p.Source, p.Version = urlSource(ref)
	default:
		p.Source, p.Version = localSource(ref)
	}
	if name == "" {
		name = archiveName(SourcePath(p.Source))
	}
	if name == "" && IsLocalSource(p.Source) {
		// "-e ." and the like: the project itself, which is dropped as
		// the project's own code unless the folder is outside.
		name = p.Source
	}
	if name == "" {
		return Package{}, false
	}
	p.Name = normalizePyPI(name)
	return p, true
}

// archiveName guesses the project name of a reference without one: the
// part before the version of a wheel or sdist file name
// (name-1.0-py3-none-any.whl, name-1.0.tar.gz), or else the last segment
// of the path, the folder a local project is in. It returns "" when there
// is nothing to go on.
func archiveName(p string) string {
	p = strings.TrimRight(p, "/\\")
	if i := strings.LastIndexAny(p, "/\\"); i >= 0 {
		p = p[i+1:]
	}
	if p == "" || p == "." || p == ".." {
		return ""
	}
	if !isArchive(p) {
		return p
	}
	name, _, _ := strings.Cut(p, "-")
	return name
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
		return nil, nil, invalid("Pipfile.lock JSON", data, err)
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
			Git     string `json:"git"`
			Ref     string `json:"ref"`
			Path    string `json:"path"`
			File    string `json:"file"`
		}
		if err := json.Unmarshal(raw, &deps); err != nil {
			return nil, nil, invalid(section+" section", nil, err)
		}
		for name, d := range deps {
			p := Package{Name: normalizePyPI(name), Dev: section == "develop"}
			switch {
			case d.Git != "":
				p.Source, p.Version = gitSource(d.Git, d.Ref)
			case d.File != "" && hasAnyPrefix(d.File, "http://", "https://"):
				p.Source, p.Version = urlSource(d.File)
			case d.File != "":
				p.Source, p.Version = localSource(d.File)
			case d.Path != "":
				p.Source, p.Version = localSource(d.Path)
			default:
				v, ok := strings.CutPrefix(d.Version, "==")
				if !ok || v == "" {
					skipped++
					continue
				}
				p.Version = strings.TrimPrefix(v, "=")
			}
			// "develop" holds the [dev-packages]; one also in "default" is
			// needed at runtime, which dedupe settles.
			pkgs = append(pkgs, p)
		}
	}
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s without a pinned version", plural(skipped, "package")))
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
				Type              string `toml:"type"`
				URL               string `toml:"url"`
				Reference         string `toml:"reference"`
				ResolvedReference string `toml:"resolved_reference"`
			} `toml:"source"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, nil, invalid("poetry.lock", data, err)
	}
	var pkgs []Package
	skipped := 0
	for _, p := range lock.Package {
		pkg := Package{Name: normalizePyPI(p.Name), Version: p.Version, Dev: poetryDev(p.Category, p.Groups)}
		src := p.Source
		switch src.Type {
		case "", "legacy":
		case "git":
			ref := src.ResolvedReference
			if ref == "" {
				ref = src.Reference
			}
			pkg.Source, pkg.Version = gitSource(src.URL, ref)
		case "url":
			pkg.Source, pkg.Version = urlSource(src.URL)
		case "file":
			pkg.Source, pkg.Version = "file:"+src.URL, "file:"+src.URL
		case "directory":
			pkg.Source, pkg.Version = "path:"+src.URL, "path:"+src.URL
		default:
			skipped++
			continue
		}
		if pkg.Version == "" {
			skipped++
			continue
		}
		pkgs = append(pkgs, pkg)
	}
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s from an unknown kind of source", plural(skipped, "package")))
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
		return nil, nil, invalid("uv.lock", data, err)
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
		pkg := Package{Name: normalizePyPI(p.Name), Version: p.Version}
		str := func(key string) string { s, _ := p.Source[key].(string); return s }
		switch {
		case hasAnyKey(p.Source, "registry"):
			if p.Version == "" {
				skipped++
				continue
			}
		case hasAnyKey(p.Source, "virtual"):
			continue // the project itself
		case str("git") != "":
			// https://github.com/x/y?rev=main#<commit>
			repo, commit, _ := strings.Cut(str("git"), "#")
			pkg.Source, pkg.Version = gitSource(repo, commit)
		case str("url") != "":
			pkg.Source, pkg.Version = urlSource(str("url"))
		case str("path") != "":
			pkg.Source, pkg.Version = "file:"+str("path"), "file:"+str("path")
		case str("directory") != "":
			pkg.Source, pkg.Version = "path:"+str("directory"), "path:"+str("directory")
		case str("editable") != "":
			// Workspace members are editable folders inside the
			// repository, dropped later as the project's own code.
			pkg.Source, pkg.Version = "path:"+str("editable"), "path:"+str("editable")
		default:
			skipped++
			continue
		}
		pkgs = append(pkgs, pkg)
	}
	markTransitive(pkgs, direct)
	markUvDev(pkgs, lock.Package)
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s from an unknown kind of source", plural(skipped, "package")))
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
