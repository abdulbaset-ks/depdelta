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
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid Cargo.lock: %w", err)
	}
	var pkgs []Package
	git := 0
	for _, p := range lock.Package {
		switch {
		case p.Source == "":
			continue // a crate in this workspace
		case strings.HasPrefix(p.Source, "registry+"), strings.HasPrefix(p.Source, "sparse+"):
			pkgs = append(pkgs, Package{Name: p.Name, Version: p.Version})
		default:
			git++
		}
	}
	var warnings []string
	if git > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s from git or other non-registry sources", plural(git, "crate")))
	}
	return pkgs, warnings, nil
}
