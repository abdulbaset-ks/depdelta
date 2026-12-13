package lockfile

import (
	"encoding/json"
	"fmt"
)

// ---- bun.lock (Bun 1.1.39+ text lockfile) ----

func parseBun(data []byte) ([]Package, []string, error) {
	var lock struct {
		LockfileVersion *int `json:"lockfileVersion"`
		// Install path ("chalk/supports-color" when nested) to an array whose
		// first element is "name@version" (or a workspace, git, file or URL
		// reference).
		Packages map[string][]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(stripJSONC(data), &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid bun.lock: %w", err)
	}
	if lock.LockfileVersion == nil {
		return nil, nil, fmt.Errorf("not a bun.lock: no lockfileVersion")
	}
	var pkgs []Package
	skipped := 0
	for key, entry := range lock.Packages {
		var spec string
		if len(entry) == 0 || json.Unmarshal(entry[0], &spec) != nil {
			return nil, nil, fmt.Errorf("package %q: expected [\"name@version\", ...]", key)
		}
		// The first element names the real package, also for aliases.
		name, version, ok := splitNpmSpec(spec)
		if !ok || version == "" {
			return nil, nil, fmt.Errorf("package %q: cannot read name and version from %q", key, spec)
		}
		if !looksLikeVersion(version) {
			skipped++ // workspace:, github:, file:, link: or a tarball URL
			continue
		}
		pkgs = append(pkgs, Package{Name: name, Version: version})
	}
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s not installed from the registry", plural(skipped, "entry")))
	}
	return pkgs, warnings, nil
}

// stripJSONC turns JSON with comments and trailing commas, as Bun writes
// it, into plain JSON. Text inside strings is left alone.
func stripJSONC(data []byte) []byte {
	// First drop comments, then commas that only precede a closing bracket.
	noComments := make([]byte, 0, len(data))
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch {
		case inString:
			noComments = append(noComments, c)
			if c == '\\' && i+1 < len(data) {
				i++
				noComments = append(noComments, data[i])
			} else if c == '"' {
				inString = false
			}
		case c == '"':
			inString = true
			noComments = append(noComments, c)
		case c == '/' && i+1 < len(data) && data[i+1] == '/':
			for i < len(data) && data[i] != '\n' {
				i++
			}
			if i < len(data) {
				noComments = append(noComments, '\n')
			}
		case c == '/' && i+1 < len(data) && data[i+1] == '*':
			i += 2
			for i+1 < len(data) && (data[i] != '*' || data[i+1] != '/') {
				i++
			}
			i++ // the loop's own i++ steps past the final '/'
			noComments = append(noComments, ' ')
		default:
			noComments = append(noComments, c)
		}
	}
	out := make([]byte, 0, len(noComments))
	inString = false
	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		switch {
		case inString:
			if c == '\\' && i+1 < len(noComments) {
				out = append(out, c)
				i++
				c = noComments[i]
			} else if c == '"' {
				inString = false
			}
		case c == '"':
			inString = true
		case c == ',':
			j := i + 1
			for j < len(noComments) && isJSONSpace(noComments[j]) {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue // trailing comma
			}
		}
		out = append(out, c)
	}
	return out
}

func isJSONSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }
