package lockfile

import (
	"fmt"

	"golang.org/x/mod/modfile"
)

// parseGoMod reads the module requirements of a go.mod file, applying
// replace directives. Since Go 1.17 go.mod lists every module needed to build
// the main module's packages, so it is the dependency list that matters.
func parseGoMod(data []byte) ([]Package, []string, error) {
	f, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid go.mod: %w", err)
	}
	var pkgs []Package
	for _, r := range f.Require {
		path, version := r.Mod.Path, r.Mod.Version
		// A replace naming this exact version wins over one for all versions.
		var match *modfile.Replace
		for _, rep := range f.Replace {
			if rep.Old.Path != path {
				continue
			}
			if rep.Old.Version == version {
				match = rep
				break
			}
			if rep.Old.Version == "" {
				match = rep
			}
		}
		if match != nil {
			path, version = match.New.Path, match.New.Version
		}
		if version == "" {
			// Replaced by a directory. One inside the repository is the
			// project's own code and is dropped later; one outside is
			// code this change does not show.
			pkgs = append(pkgs, Package{Name: r.Mod.Path, Version: "path:" + path, Source: "path:" + path, Transitive: r.Indirect})
			continue
		}
		pkgs = append(pkgs, Package{Name: path, Version: version, Transitive: r.Indirect})
	}
	return pkgs, nil, nil
}
