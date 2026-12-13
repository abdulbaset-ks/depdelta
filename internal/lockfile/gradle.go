package lockfile

import (
	"fmt"
	"strings"
)

// ---- gradle.lockfile ----

// parseGradle reads "group:artifact:version=configuration,..." lines. The
// OSV Maven name of a package is "group:artifact".
func parseGradle(data []byte) ([]Package, []string, error) {
	var pkgs []Package
	for i, raw := range lines(data) {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		coord, _, _ := strings.Cut(l, "=")
		if coord == "empty" {
			continue // configurations that resolve to nothing
		}
		parts := strings.Split(coord, ":")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" || strings.ContainsAny(coord, " \t") {
			return nil, nil, fmt.Errorf("line %d: expected group:artifact:version, got %q", i+1, raw)
		}
		pkgs = append(pkgs, Package{Name: parts[0] + ":" + parts[1], Version: parts[2]})
	}
	return pkgs, nil, nil
}
