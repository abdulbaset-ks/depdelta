package lockfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// ---- package-lock.json / npm-shrinkwrap.json ----

type npmLock struct {
	LockfileVersion int                 `json:"lockfileVersion"`
	Packages        map[string]npmPkg   `json:"packages"`
	Dependencies    map[string]npmDepV1 `json:"dependencies"`
}

type npmPkg struct {
	Name             string          `json:"name"`
	Version          string          `json:"version"`
	License          json.RawMessage `json:"license"`
	Link             bool            `json:"link"`
	HasInstallScript bool            `json:"hasInstallScript"`
	// Dev is true when only the project's devDependencies need the
	// package. npm also writes "devOptional" for a package that the dev
	// tree needs and an optional runtime dependency needs too; that one is
	// installed without dev dependencies as well, so it is not dev-only.
	Dev bool `json:"dev"`
	// Only the names of dependencies matter, to tell direct from transitive.
	Dependencies         map[string]json.RawMessage `json:"dependencies"`
	DevDependencies      map[string]json.RawMessage `json:"devDependencies"`
	OptionalDependencies map[string]json.RawMessage `json:"optionalDependencies"`
	PeerDependencies     map[string]json.RawMessage `json:"peerDependencies"`
}

type npmDepV1 struct {
	Version      string              `json:"version"`
	Dev          bool                `json:"dev"`
	Dependencies map[string]npmDepV1 `json:"dependencies"`
}

func parseNpm(data []byte) ([]Package, []string, error) {
	var lock npmLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid package-lock JSON: %w", err)
	}
	var pkgs []Package
	skipped := 0
	if len(lock.Packages) > 0 {
		// lockfileVersion 2 and 3: flat "packages" map keyed by install path.
		direct := npmDirect(lock.Packages)
		for key, p := range lock.Packages {
			idx := strings.LastIndex(key, "node_modules/")
			if key == "" || idx < 0 || p.Link {
				continue // project root, workspace member or symlink
			}
			name := key[idx+len("node_modules/"):]
			if p.Name != "" {
				name = p.Name // aliased install ("foo": "npm:bar@1")
			}
			if p.Version == "" || !looksLikeVersion(p.Version) {
				skipped++
				continue
			}
			// A direct dependency is installed right under the project or a
			// workspace; a copy nested under another package is transitive.
			installName := key[idx+len("node_modules/"):]
			topLevel := strings.Count(key, "node_modules/") == 1
			pkgs = append(pkgs, Package{
				Name:          name,
				Version:       p.Version,
				License:       npmLicense(p.License),
				InstallScript: p.HasInstallScript,
				Transitive:    direct != nil && !(topLevel && direct[installName]),
				Dev:           p.Dev,
			})
		}
	} else {
		// lockfileVersion 1: nested "dependencies".
		var walk func(map[string]npmDepV1)
		walk = func(deps map[string]npmDepV1) {
			for name, d := range deps {
				n, v := name, d.Version
				if rest, ok := strings.CutPrefix(v, "npm:"); ok {
					if at := strings.LastIndex(rest, "@"); at > 0 {
						n, v = rest[:at], rest[at+1:]
					}
				}
				if looksLikeVersion(v) {
					pkgs = append(pkgs, Package{Name: n, Version: v, Dev: d.Dev})
				} else {
					skipped++
				}
				walk(d.Dependencies)
			}
		}
		walk(lock.Dependencies)
	}
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s not installed from the registry (git, file or URL)", plural(skipped, "package")))
	}
	return pkgs, warnings, nil
}

// npmDirect returns the names the project root and its workspaces depend on
// directly, or nil when the lockfile has no root entry to read them from.
func npmDirect(pkgs map[string]npmPkg) map[string]bool {
	if _, ok := pkgs[""]; !ok {
		return nil
	}
	direct := map[string]bool{}
	for key, p := range pkgs {
		if strings.Contains(key, "node_modules/") {
			continue
		}
		for _, deps := range []map[string]json.RawMessage{p.Dependencies, p.DevDependencies, p.OptionalDependencies, p.PeerDependencies} {
			for name := range deps {
				direct[name] = true
			}
		}
	}
	return direct
}

func npmLicense(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var obj struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return obj.Type
	}
	return ""
}

// looksLikeVersion reports whether v starts like a registry version number
// rather than a git URL, tarball URL or file path.
func looksLikeVersion(v string) bool {
	v = strings.TrimPrefix(v, "v")
	return v != "" && v[0] >= '0' && v[0] <= '9' && !strings.ContainsAny(v, "/:")
}

// ---- yarn.lock (classic v1 and berry v2+) ----

func parseYarn(data []byte) ([]Package, []string, error) {
	if isYarnBerry(data) {
		return parseYarnBerry(data)
	}
	return parseYarnClassic(data)
}

// isYarnBerry reports whether a yarn.lock was written by Yarn 2 or newer.
func isYarnBerry(data []byte) bool {
	for _, l := range lines(data) {
		if strings.HasPrefix(l, "__metadata:") {
			return true
		}
	}
	return false
}

// splitNpmSpec splits "name@range" (name may be scoped) into its parts.
func splitNpmSpec(spec string) (name, rng string, ok bool) {
	if len(spec) < 2 {
		return "", "", false
	}
	at := strings.Index(spec[1:], "@")
	if at < 0 {
		return spec, "", true
	}
	return spec[:at+1], spec[at+2:], true
}

func parseYarnClassic(data []byte) ([]Package, []string, error) {
	var pkgs []Package
	name := ""
	local := false
	skipped := 0
	for i, raw := range lines(data) {
		if strings.TrimSpace(raw) == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		if !strings.HasPrefix(raw, " ") {
			if !strings.HasSuffix(raw, ":") {
				return nil, nil, fmt.Errorf("line %d: unexpected content %q", i+1, raw)
			}
			first := strings.SplitN(strings.TrimSuffix(raw, ":"), ",", 2)[0]
			first = strings.Trim(strings.TrimSpace(first), `"`)
			n, rng, ok := splitNpmSpec(first)
			if !ok {
				return nil, nil, fmt.Errorf("line %d: cannot read package name from %q", i+1, raw)
			}
			if real, ok := strings.CutPrefix(rng, "npm:"); ok {
				// alias: "alias@npm:real@^1"
				if rn, _, ok := splitNpmSpec(real); ok && strings.Contains(real[1:], "@") {
					n = rn
				}
			}
			name = n
			local = hasAnyPrefix(rng, "file:", "link:", "portal:", "workspace:")
			continue
		}
		t := strings.TrimSpace(raw)
		if !strings.HasPrefix(raw, "  ") || strings.HasPrefix(raw, "   ") || !strings.HasPrefix(t, "version ") {
			continue
		}
		v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "version ")), `"`)
		if name == "" {
			continue
		}
		if local || !looksLikeVersion(v) {
			skipped++
		} else {
			pkgs = append(pkgs, Package{Name: name, Version: v})
		}
		name = ""
	}
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s not installed from the registry", plural(skipped, "entry")))
	}
	return pkgs, warnings, nil
}

type yarnBerryEntry struct {
	Version    string `yaml:"version"`
	Resolution string `yaml:"resolution"`
	// Workspace entries list the project's direct dependencies.
	Dependencies         map[string]string `yaml:"dependencies"`
	DevDependencies      map[string]string `yaml:"devDependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
	PeerDependencies     map[string]string `yaml:"peerDependencies"`
}

func parseYarnBerry(data []byte) ([]Package, []string, error) {
	var doc map[string]yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("invalid yarn.lock: %w", err)
	}
	var pkgs []Package
	var direct map[string]bool
	var wsDeps [][2]string          // workspace dependencies: name, range
	resolved := map[string]string{} // descriptor -> name@version
	skipped := 0
	for key, node := range doc {
		if key == "__metadata" {
			continue
		}
		var e yarnBerryEntry
		if err := node.Decode(&e); err != nil {
			return nil, nil, fmt.Errorf("entry %q: %w", key, err)
		}
		i := strings.Index(e.Resolution, "@npm:")
		if i <= 0 {
			if strings.Contains(e.Resolution, "@workspace:") {
				if direct == nil {
					direct = map[string]bool{}
				}
				for _, deps := range []map[string]string{e.Dependencies, e.DevDependencies, e.OptionalDependencies, e.PeerDependencies} {
					for name, rng := range deps {
						wsDeps = append(wsDeps, [2]string{name, rng})
					}
				}
			} else {
				skipped++ // patch, git, file or link
			}
			continue
		}
		name := e.Resolution[:i]
		version := e.Resolution[i+len("@npm:"):]
		if version == "" {
			version = e.Version
		}
		pkgs = append(pkgs, Package{Name: name, Version: version})
		// The key lists the descriptors this resolution satisfies:
		// "foo@npm:^1.0.0, foo@npm:^1.2.0".
		for _, d := range strings.Split(key, ",") {
			resolved[strings.Trim(strings.TrimSpace(d), `"`)] = name + "@" + version
		}
	}
	// A workspace dependency is direct in the version its descriptor
	// resolved to, under the real name when it is an alias (npm:bar@^1).
	for _, d := range wsDeps {
		name, rng := d[0], d[1]
		desc := name + "@" + rng
		if !strings.Contains(rng, ":") {
			desc = name + "@npm:" + rng
		}
		if nv, ok := resolved[desc]; ok {
			direct[nv] = true
		} else {
			direct[name] = true
		}
	}
	markTransitive(pkgs, direct)
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s not resolved from the npm registry", plural(skipped, "entry")))
	}
	return pkgs, warnings, nil
}

// ---- pnpm-lock.yaml (lockfile v5, v6 and v9) ----

type pnpmLock struct {
	Packages map[string]pnpmEntry `yaml:"packages"`
	// Snapshots (v9) hold each installed package's own dependencies, the
	// graph that tells which packages only development needs.
	Snapshots map[string]pnpmSnapshot `yaml:"snapshots"`
	// Importers (v6+ workspaces, v9) or the top-level sections (v5 and v6
	// single projects) list the project's direct dependencies.
	Importers            map[string]map[string]yaml.Node `yaml:"importers"`
	Dependencies         map[string]yaml.Node            `yaml:"dependencies"`
	DevDependencies      map[string]yaml.Node            `yaml:"devDependencies"`
	OptionalDependencies map[string]yaml.Node            `yaml:"optionalDependencies"`
}

type pnpmEntry struct {
	Name    string `yaml:"name"`
	Version string `yaml:"version"`
	// Dev (v5, v6) is true when only devDependencies need the package,
	// false when only the rest does, and absent when both do.
	Dev *bool `yaml:"dev"`
}

type pnpmSnapshot struct {
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

var pnpmDepSections = []string{"dependencies", "devDependencies", "optionalDependencies"}

// addDirect records the direct dependency names one pnpm document lists.
// It returns the set, created on first use.
func (l *pnpmLock) addDirect(direct map[string]bool) map[string]bool {
	add := func(deps map[string]yaml.Node) {
		if deps == nil {
			return
		}
		if direct == nil {
			direct = map[string]bool{}
		}
		for name, node := range deps {
			direct[pnpmDirectKey(name, node)] = true
		}
	}
	add(l.Dependencies)
	add(l.DevDependencies)
	add(l.OptionalDependencies)
	for _, imp := range l.Importers {
		for _, section := range pnpmDepSections {
			node, ok := imp[section]
			if !ok {
				continue
			}
			var deps map[string]yaml.Node
			if node.Decode(&deps) == nil {
				add(deps)
			}
		}
	}
	return direct
}

// pnpmDirectKey returns "name@version" for one direct dependency entry,
// with the real name when it is an alias, or just the name when the entry
// does not say which version (a link or an unknown shape).
func pnpmDirectKey(name string, node yaml.Node) string {
	ver := node.Value
	if node.Kind == yaml.MappingNode {
		var e struct {
			Version string `yaml:"version"`
		}
		if node.Decode(&e) != nil {
			return name
		}
		ver = e.Version
	}
	if ver == "" || strings.Contains(ver, ":") {
		return name // link:, file:, workspace:
	}
	if i := strings.Index(ver, "("); i >= 0 {
		ver = ver[:i] // v6/v9 peer suffix
	}
	if strings.HasPrefix(ver, "/") || strings.LastIndex(ver, "@") > 0 {
		// An alias: "bar@1.0.0" (v6, v9) or "/bar/1.0.0" (v5).
		if n, v := parsePnpmKey(ver); n != "" && v != "" {
			v, _, _ = strings.Cut(v, "_")
			return n + "@" + v
		}
		return name
	}
	if i := strings.Index(ver, "_"); i >= 0 {
		ver = ver[:i] // v5 peer suffix: 1.0.0_react@17.0.2
	}
	return name + "@" + ver
}

// pnpmPackage reads the name and version of a package entry; ok is false
// when it is not installed from the registry.
func pnpmPackage(key string, e pnpmEntry) (name, version string, ok bool) {
	name, version = parsePnpmKey(key)
	if e.Name != "" && e.Version != "" {
		name, version = e.Name, e.Version
	}
	return name, version, name != "" && looksLikeVersion(version)
}

// pnpmID is "name@version" for a package entry, or "" when it is not
// installed from the registry.
func pnpmID(key string, e pnpmEntry) string {
	if name, version, ok := pnpmPackage(key, e); ok {
		return name + "@" + version
	}
	return ""
}

// scopes sorts one pnpm document's packages into those only development
// needs (dev) and those something else needs (runtime), by "name@version".
// A package in neither is not reachable from the project (pnpm itself, in
// the document that locks it).
func (l *pnpmLock) scopes() (dev, runtime map[string]bool) {
	dev, runtime = map[string]bool{}, map[string]bool{}
	if l.Snapshots == nil {
		// v5 and v6 record it on each package.
		for k, e := range l.Packages {
			if id := pnpmID(k, e); id != "" {
				if e.Dev != nil && *e.Dev {
					dev[id] = true
				} else {
					runtime[id] = true
				}
			}
		}
		return dev, runtime
	}
	// v9: walk the snapshots from each importer's dependencies.
	var runtimeRoots, devRoots [][2]string
	for _, imp := range l.Importers {
		for _, section := range pnpmDepSections {
			node, ok := imp[section]
			if !ok {
				continue
			}
			var deps map[string]yaml.Node
			if node.Decode(&deps) != nil {
				continue
			}
			for name, n := range deps {
				ver := n.Value
				if n.Kind == yaml.MappingNode {
					var e struct {
						Version string `yaml:"version"`
					}
					_ = n.Decode(&e)
					ver = e.Version
				}
				if section == "devDependencies" {
					devRoots = append(devRoots, [2]string{name, ver})
				} else {
					runtimeRoots = append(runtimeRoots, [2]string{name, ver})
				}
			}
		}
	}
	reachRuntime, ok := l.reach(runtimeRoots)
	if !ok {
		// A runtime dependency the walk cannot follow could lead anywhere,
		// so nothing can be called dev-only.
		for k, e := range l.Packages {
			if id := pnpmID(k, e); id != "" {
				runtime[id] = true
			}
		}
		return dev, runtime
	}
	reachDev, _ := l.reach(devRoots)
	for key := range reachRuntime {
		if n, v := parsePnpmKey(key); n != "" && v != "" {
			runtime[n+"@"+v] = true
		}
	}
	for key := range reachDev {
		if n, v := parsePnpmKey(key); n != "" && v != "" {
			dev[n+"@"+v] = true
		}
	}
	return dev, runtime
}

// reach returns the snapshot keys reachable from roots (name, version
// pairs as importers and snapshots write them). ok is false when a
// reference has no snapshot to follow.
func (l *pnpmLock) reach(roots [][2]string) (seen map[string]bool, ok bool) {
	seen = map[string]bool{}
	ok = true
	queue := roots
	for len(queue) > 0 {
		name, ver := queue[0][0], queue[0][1]
		queue = queue[1:]
		key, follow := pnpmSnapshotKey(name, ver)
		if !follow || seen[key] {
			continue
		}
		snap, found := l.Snapshots[key]
		if !found {
			ok = false
			continue
		}
		seen[key] = true
		for _, deps := range []map[string]string{snap.Dependencies, snap.OptionalDependencies} {
			for n, v := range deps {
				queue = append(queue, [2]string{n, v})
			}
		}
	}
	return seen, ok
}

// pnpmSnapshotKey turns a v9 dependency reference into its snapshot key:
// "1.0.0(peer@2.0.0)" under name foo is "foo@1.0.0(peer@2.0.0)", and an
// alias "bar@1.0.0" is itself the key. A workspace link has no snapshot;
// follow is false for it, since the linked importer is a root of its own.
func pnpmSnapshotKey(name, ver string) (key string, follow bool) {
	if ver == "" || strings.HasPrefix(ver, "link:") {
		return "", false
	}
	plain := ver
	if i := strings.Index(plain, "("); i >= 0 {
		plain = plain[:i]
	}
	if !strings.Contains(plain, ":") && strings.LastIndex(plain, "@") > 0 {
		return ver, true // alias
	}
	return name + "@" + ver, true
}

func parsePnpm(data []byte) ([]Package, []string, error) {
	// pnpm 11+ writes two YAML documents: one locking pnpm itself, then the
	// project's lockfile. Read them all.
	all := map[string]pnpmEntry{}
	var direct map[string]bool
	dev, runtime := map[string]bool{}, map[string]bool{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var lock pnpmLock
		err := dec.Decode(&lock)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("invalid pnpm-lock.yaml: %w", err)
		}
		for k, e := range lock.Packages {
			all[k] = e
		}
		direct = lock.addDirect(direct)
		d, r := lock.scopes()
		for id := range d {
			dev[id] = true
		}
		for id := range r {
			runtime[id] = true
		}
	}
	keys := make([]string, 0, len(all))
	for k := range all {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var pkgs []Package
	skipped := 0
	for _, k := range keys {
		name, version, ok := pnpmPackage(k, all[k])
		if !ok {
			skipped++
			continue
		}
		id := name + "@" + version
		pkgs = append(pkgs, Package{Name: name, Version: version, Dev: dev[id] && !runtime[id]})
	}
	markTransitive(pkgs, direct)
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s not resolved from the npm registry", plural(skipped, "entry")))
	}
	return pkgs, warnings, nil
}

// parsePnpmKey reads a package key in any pnpm lockfile version:
//
//	v5: /name/1.2.3, /@scope/name/1.2.3_peer@1.0.0
//	v6: /name@1.2.3, /@scope/name@1.2.3(peer@1.0.0)
//	v9: name@1.2.3, @scope/name@1.2.3
func parsePnpmKey(key string) (name, version string) {
	k := strings.TrimPrefix(key, "/")
	if i := strings.Index(k, "("); i >= 0 {
		k = k[:i]
	}
	// v5 form: the version is its own path segment.
	parts := strings.Split(k, "/")
	verIdx := 1
	if strings.HasPrefix(k, "@") {
		verIdx = 2
	}
	if len(parts) == verIdx+1 && startsWithDigit(parts[verIdx]) {
		v := parts[verIdx]
		if i := strings.Index(v, "_"); i >= 0 {
			v = v[:i]
		}
		return strings.Join(parts[:verIdx], "/"), v
	}
	// v6 and v9 form: name@version.
	at := strings.LastIndex(k, "@")
	if at <= 0 {
		return "", ""
	}
	n, v := k[:at], k[at+1:]
	if strings.ContainsAny(v, "/:") {
		return "", "" // URL, git or file dependency
	}
	return n, v
}

func startsWithDigit(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
