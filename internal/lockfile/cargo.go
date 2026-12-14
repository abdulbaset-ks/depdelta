package lockfile

import (
	"fmt"
	"strings"

	"github.com/BurntSushi/toml"
)

func parseCargo(data []byte) ([]Package, []string, error) {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  string `toml:"source"`
			// Entries read "name", "name version" or "name version (source)".
			Dependencies []string `toml:"dependencies"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid Cargo.lock: %w", err)
	}
	var pkgs []Package
	var direct map[string]bool
	other := 0
	for _, p := range lock.Package {
		switch {
		case p.Source == "":
			// A crate in this workspace, or a path dependency: the
			// project's own code. What it depends on is direct.
			if direct == nil {
				direct = map[string]bool{}
			}
			for _, d := range p.Dependencies {
				if f := strings.Fields(d); len(f) > 0 {
					direct[f[0]] = true
				}
			}
		case strings.HasPrefix(p.Source, "registry+"), strings.HasPrefix(p.Source, "sparse+"):
			pkgs = append(pkgs, Package{Name: p.Name, Version: p.Version})
		case strings.HasPrefix(p.Source, "git+"):
			// git+https://github.com/x/y?branch=main#<commit>
			repo, commit, _ := strings.Cut(p.Source, "#")
			pkg := Package{Name: p.Name}
			pkg.Source, pkg.Version = gitSource(repo, commit)
			pkgs = append(pkgs, pkg)
		default:
			other++
		}
	}
	markTransitive(pkgs, direct)
	var warnings []string
	if other > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s from an unknown kind of source", plural(other, "crate")))
	}
	return pkgs, warnings, nil
}
