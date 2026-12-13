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
	License []string `json:"license"`
	Dist    *struct {
		Type string `json:"type"`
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
			if p.Name == "" || !composerRelease(p) {
				skipped++
				continue
			}
			pkgs = append(pkgs, Package{
				Name:    p.Name,
				Version: p.Version,
				// Several licenses in composer.json mean the user may pick one.
				License: strings.Join(p.License, " OR "),
				Dev:     dev,
			})
		}
	}
	add(lock.Packages, false)
	add(lock.PackagesDev, true)
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s not installed from a tagged release (branches or local paths)", plural(skipped, "package")))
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
