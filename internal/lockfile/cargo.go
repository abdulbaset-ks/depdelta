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
			// Checksum is missing in the oldest lockfiles, which list them
			// in [metadata] as "checksum <name> <version> (<source>)".
			Checksum string `toml:"checksum"`
			// Entries read "name", "name version" or "name version (source)".
			Dependencies []string `toml:"dependencies"`
		} `toml:"package"`
		Metadata map[string]any `toml:"metadata"`
	}
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, nil, invalid("Cargo.lock", data, err)
	}
	var pkgs []Package
	var direct map[string]bool
	other := 0
	registries := registryCache{}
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
			pkg := Package{Name: p.Name, Version: p.Version, Registries: registries.get(p.Source)}
			sum := p.Checksum
			if sum == "" && len(lock.Metadata) > 0 {
				sum, _ = lock.Metadata["checksum "+p.Name+" "+p.Version+" ("+p.Source+")"].(string)
			}
			if sum != "" {
				pkg.Digests = []Digest{{Algo: "sha256", Value: sum}}
			}
			pkgs = append(pkgs, pkg)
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
