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
			pkgs = append(pkgs, Package{Name: normalizePyPI(name), Version: strings.TrimPrefix(v, "=")})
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
			Source  struct {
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
			pkgs = append(pkgs, Package{Name: normalizePyPI(p.Name), Version: p.Version})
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

// ---- uv.lock ----

type uvDep struct {
	Name string `toml:"name"`
}

func parseUv(data []byte) ([]Package, []string, error) {
	var lock struct {
		Package []struct {
			Name    string         `toml:"name"`
			Version string         `toml:"version"`
			Source  map[string]any `toml:"source"`
			// The project's own entries list its direct dependencies.
			Dependencies         []uvDep            `toml:"dependencies"`
			OptionalDependencies map[string][]uvDep `toml:"optional-dependencies"`
			DevDependencies      map[string][]uvDep `toml:"dev-dependencies"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid uv.lock: %w", err)
	}
	var pkgs []Package
	var direct map[string]bool
	skipped := 0
	for _, p := range lock.Package {
		if hasAnyKey(p.Source, "virtual", "editable") {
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
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s installed from git or a URL", plural(skipped, "package")))
	}
	return pkgs, warnings, nil
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}
