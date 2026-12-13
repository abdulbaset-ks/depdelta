package lockfile

import (
	"fmt"
	"strings"
)

// ---- Gemfile.lock (Bundler) ----

// gemfileSections are the top-level headings Bundler writes. A file with
// none of them is not a Gemfile.lock.
var gemfileSections = map[string]bool{
	"GEM": true, "GIT": true, "PATH": true, "PLUGIN SOURCE": true, "PLATFORMS": true,
	"DEPENDENCIES": true, "RUBY VERSION": true, "BUNDLED WITH": true, "CHECKSUMS": true,
}

func parseGemfile(data []byte) ([]Package, []string, error) {
	var pkgs []Package
	section := ""
	inSpecs := false
	known := false
	other := 0
	for i, raw := range lines(data) {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if !strings.HasPrefix(raw, " ") {
			section = strings.TrimSpace(raw)
			known = known || gemfileSections[section]
			inSpecs = false
			continue
		}
		if section != "GEM" && section != "GIT" && section != "PATH" {
			continue
		}
		if raw == "  specs:" {
			inSpecs = true
			continue
		}
		// Gems are indented four spaces; their own dependencies six.
		if !inSpecs || !strings.HasPrefix(raw, "    ") || strings.HasPrefix(raw, "     ") {
			continue
		}
		name, version, ok := parseGemSpec(strings.TrimSpace(raw))
		if !ok {
			return nil, nil, fmt.Errorf("line %d: cannot read gem name and version from %q", i+1, raw)
		}
		if section != "GEM" {
			other++ // from a git repository or a local path, not rubygems.org
			continue
		}
		pkgs = append(pkgs, Package{Name: name, Version: version})
	}
	if !known {
		return nil, nil, fmt.Errorf("not a Gemfile.lock: no GEM, DEPENDENCIES or other Bundler section")
	}
	var warnings []string
	if other > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s from git or local paths", plural(other, "gem")))
	}
	return pkgs, warnings, nil
}

// parseGemSpec reads "name (version)". Gems built for one platform carry it
// after the version, "nokogiri (1.16.0-x86_64-linux)"; RubyGems versions
// never contain a dash, so the version is the part before it.
func parseGemSpec(s string) (name, version string, ok bool) {
	name, rest, found := strings.Cut(s, " (")
	if !found || name == "" || strings.ContainsAny(name, " ()") || !strings.HasSuffix(rest, ")") {
		return "", "", false
	}
	version, _, _ = strings.Cut(strings.TrimSuffix(rest, ")"), "-")
	if version == "" || strings.ContainsAny(version, " ()") {
		return "", "", false
	}
	return name, version, true
}
