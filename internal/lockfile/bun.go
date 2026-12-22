package lockfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ---- bun.lock (Bun 1.1.39+ text lockfile) ----

func parseBun(data []byte) ([]Package, []string, error) {
	var lock struct {
		LockfileVersion *int `json:"lockfileVersion"`
		// Install path ("chalk/supports-color" when nested) to an array whose
		// first element is "name@version" (or a workspace, git, file or URL
		// reference).
		Packages map[string][]json.RawMessage `json:"packages"`
		// Each workspace's own dependencies, by the name it uses for them.
		Workspaces map[string]struct {
			Name                 string            `json:"name"`
			Dependencies         map[string]string `json:"dependencies"`
			DevDependencies      map[string]string `json:"devDependencies"`
			OptionalDependencies map[string]string `json:"optionalDependencies"`
			PeerDependencies     map[string]string `json:"peerDependencies"`
		} `json:"workspaces"`
	}
	if err := unmarshalExact(stripJSONC(data), &lock); err != nil {
		return nil, nil, invalid("bun.lock", data, err)
	}
	if lock.LockfileVersion == nil {
		return nil, nil, fmt.Errorf("not a bun.lock: no lockfileVersion")
	}
	// A package is direct when a workspace depends on it by the name its
	// top-level install path uses, or by "<workspace>/<name>" when that
	// workspace pins its own version; other nested paths ("a/b") are not.
	var direct map[string]bool
	// devDirect and runtimeDirect split the top-level names workspaces
	// depend on by section.
	devDirect, runtimeDirect := map[string]bool{}, map[string]bool{}
	if len(lock.Workspaces) > 0 {
		direct = map[string]bool{}
		for _, w := range lock.Workspaces {
			for i, deps := range []map[string]string{w.Dependencies, w.DevDependencies, w.OptionalDependencies, w.PeerDependencies} {
				for name := range deps {
					direct[name] = true
					if w.Name != "" {
						direct[w.Name+"/"+name] = true
					}
					if i == 1 {
						devDirect[name] = true
					} else {
						runtimeDirect[name] = true
					}
				}
			}
		}
	}
	required := bunRequired(lock.Packages)
	var pkgs []Package
	skipped := 0
	for key, entry := range lock.Packages {
		var spec string
		if len(entry) == 0 || json.Unmarshal(entry[0], &spec) != nil {
			return nil, nil, errors.New("a package entry is not of the form [\"name@version\", ...]")
		}
		// The first element names the real package, also for aliases.
		name, version, ok := splitNpmSpec(spec)
		if !ok || version == "" {
			return nil, nil, errors.New("cannot read name and version of a package entry")
		}
		p := Package{Name: name, Version: version, Transitive: direct != nil && !direct[key]}
		switch {
		case looksLikeVersion(version):
			// ["name@version", tarball URL or "", {metadata}, integrity]. The
			// URL is empty for the default registry.
			var tarball, integrity, registry string
			if len(entry) > 1 && json.Unmarshal(entry[1], &tarball) != nil {
				tarball = "" // no URL: the metadata follows
			}
			if json.Unmarshal(entry[len(entry)-1], &integrity) != nil {
				integrity = ""
			}
			if len(entry) > 1 && tarball == integrity {
				integrity = "" // the URL is the last element
			}
			p.Source, p.Version, registry = npmResolved(name, version, tarball, false)
			p.Registries, p.Digests = npmRegistries(registry), npmDigests(p.Source, integrity)
		case strings.HasPrefix(version, "workspace:"):
			continue // a workspace member: the project's own code
		case strings.HasPrefix(version, "link:"):
			dir := strings.TrimPrefix(version, "link:")
			p.Source, p.Version = "path:"+dir, "path:"+dir
		case isGitRef(version):
			// The last element is the resolved id: "<owner>-<repo>-<short
			// commit>" for github:, the commit for git URLs.
			repo, ref, _ := strings.Cut(version, "#")
			if commit := bunResolvedCommit(entry); commit != "" {
				ref = commit
			}
			p.Source, p.Version = gitSource(repo, ref)
		case strings.HasPrefix(version, "file:"), strings.HasPrefix(version, "http://"), strings.HasPrefix(version, "https://"):
			p.Source, p.Version = sourceFor(version)
		default:
			skipped++
			continue
		}
		// bun.lock has no dev marker. A top-level install is dev-only when
		// workspaces list it only under devDependencies and no package
		// depends on it, since a runtime package could share the hoisted
		// copy. Transitive packages are left unknown (false).
		p.Dev = devDirect[key] && !runtimeDirect[key] && !required[key]
		pkgs = append(pkgs, p)
	}
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s that could not be read", plural(skipped, "entry")))
	}
	return pkgs, warnings, nil
}

// bunRequired returns every name some package entry depends on, from the
// metadata object that follows "name@version" in each entry. An entry
// whose metadata cannot be read makes every name count, since its
// dependencies are unknown.
func bunRequired(pkgs map[string][]json.RawMessage) map[string]bool {
	required := map[string]bool{}
	for _, entry := range pkgs {
		for _, raw := range entry[min(1, len(entry)):] {
			var meta struct {
				Dependencies         map[string]string `json:"dependencies"`
				OptionalDependencies map[string]string `json:"optionalDependencies"`
				PeerDependencies     map[string]string `json:"peerDependencies"`
			}
			if len(raw) == 0 || raw[0] != '{' {
				continue
			}
			if unmarshalExact(raw, &meta) != nil {
				for key := range pkgs {
					required[key] = true
				}
				return required
			}
			for _, deps := range []map[string]string{meta.Dependencies, meta.OptionalDependencies, meta.PeerDependencies} {
				for name := range deps {
					required[name] = true
				}
			}
		}
	}
	return required
}

// bunResolvedCommit returns the commit a git entry resolved to, from its
// last element, or "" when there is none.
func bunResolvedCommit(entry []json.RawMessage) string {
	if len(entry) < 3 {
		return ""
	}
	var id string
	if json.Unmarshal(entry[len(entry)-1], &id) != nil {
		return ""
	}
	if i := strings.LastIndex(id, "-"); i >= 0 {
		id = id[i+1:]
	}
	if !commitRE.MatchString(id) {
		return ""
	}
	return id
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
