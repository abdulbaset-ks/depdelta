package lockfile

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ---- composer.lock (PHP) ----

type composerPkg struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Type    string   `json:"type"`
	License []string `json:"license"`
	Source  *struct {
		Type      string `json:"type"`
		URL       string `json:"url"`
		Reference string `json:"reference"`
	} `json:"source"`
	Dist *struct {
		Type      string `json:"type"`
		URL       string `json:"url"`
		Reference string `json:"reference"`
	} `json:"dist"`
}

func parseComposer(data []byte) ([]Package, []string, error) {
	var lock struct {
		Packages    []composerPkg `json:"packages"`
		PackagesDev []composerPkg `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid composer.lock JSON: %w", err)
	}
	var pkgs []Package
	skipped := 0
	add := func(list []composerPkg, dev bool) {
		for _, p := range list {
			if p.Name == "" {
				skipped++
				continue
			}
			pkg := Package{
				Name:    p.Name,
				Version: p.Version,
				// Several licenses in composer.json mean the user may pick one.
				License: strings.Join(p.License, " OR "),
				Dev:     dev,
				// A Composer plugin runs its own code inside every
				// composer install and update.
				InstallScript: p.Type == "composer-plugin",
			}
			if !composerRelease(p) {
				var ok bool
				if pkg.Source, pkg.Version, ok = composerSource(p); !ok {
					skipped++
					continue
				}
			}
			pkgs = append(pkgs, pkg)
		}
	}
	add(lock.Packages, false)
	add(lock.PackagesDev, true)
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s without a name, tagged release or source", plural(skipped, "package")))
	}
	return pkgs, warnings, nil
}

// composerRelease reports whether p is a tagged release, which advisories can
// name, rather than a branch ("dev-main", "2.x-dev") or a local path.
func composerRelease(p composerPkg) bool {
	if p.Dist != nil && p.Dist.Type == "path" {
		return false
	}
	v := strings.ToLower(p.Version)
	return looksLikeVersion(v) && !strings.HasSuffix(v, "-dev")
}

// composerSource describes where a branch or path package comes from: a
// path repository, a VCS checkout at a commit, or a download.
func composerSource(p composerPkg) (source, version string, ok bool) {
	switch {
	case p.Dist != nil && p.Dist.Type == "path":
		return "path:" + p.Dist.URL, "path:" + p.Dist.URL, p.Dist.URL != ""
	case p.Source != nil && p.Source.URL != "" && (p.Source.Type == "git" || p.Source.Type == "hg" || p.Source.Type == "svn"):
		source, version = gitSource(p.Source.URL, p.Source.Reference)
		return source, version, true
	case p.Dist != nil && p.Dist.URL != "":
		source, version = urlSource(p.Dist.URL)
		if ref := p.Dist.Reference; commitRE.MatchString(ref) && !strings.Contains(source, ref) {
			source += "#" + ref
			version = ref
		}
		return source, version, true
	}
	return "", "", false
}
