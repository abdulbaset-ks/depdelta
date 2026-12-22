package lockfile

import (
	"fmt"
)

// ---- packages.lock.json (NuGet) ----

type nugetDep struct {
	Type     string `json:"type"`
	Resolved string `json:"resolved"`
	// ContentHash covers the package without its signatures.
	ContentHash string `json:"contentHash"`
}

func parseNuGet(data []byte) ([]Package, []string, error) {
	var lock struct {
		Version int `json:"version"`
		// Target framework (and runtime, "net8.0/win-x64") to package name.
		Dependencies map[string]map[string]nugetDep `json:"dependencies"`
	}
	if err := unmarshalExact(data, &lock); err != nil {
		return nil, nil, invalid("packages.lock.json", data, err)
	}
	if lock.Version == 0 && lock.Dependencies == nil {
		return nil, nil, fmt.Errorf("not a NuGet packages.lock.json: no version or dependencies")
	}
	var pkgs []Package
	skipped := 0
	for _, deps := range lock.Dependencies {
		for name, d := range deps {
			if d.Type == "Project" {
				continue // another project in this solution
			}
			// Direct, Transitive and CentralTransitive come from a feed.
			if d.Resolved == "" || !looksLikeVersion(d.Resolved) {
				skipped++
				continue
			}
			// The lockfile says which packages the project references itself.
			p := Package{Name: name, Version: d.Resolved, Transitive: d.Type != "Direct"}
			if d.ContentHash != "" {
				p.Digests = []Digest{{Algo: "nuget", Value: d.ContentHash}}
			}
			pkgs = append(pkgs, p)
		}
	}
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s without a resolved version", plural(skipped, "package")))
	}
	return pkgs, warnings, nil
}
