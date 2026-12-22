package lockfile

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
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
	Resolved         string          `json:"resolved"`
	Integrity        string          `json:"integrity"`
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
	Version string `json:"version"`
	Dev     bool   `json:"dev"`
	// Resolved is a URL, or false for some bundled packages (npm 5 and 6).
	Resolved     any                 `json:"resolved"`
	Integrity    string              `json:"integrity"`
	Dependencies map[string]npmDepV1 `json:"dependencies"`
}

func parseNpm(data []byte) ([]Package, []string, error) {
	var lock npmLock
	if err := unmarshalExact(data, &lock); err != nil {
		return nil, nil, invalid("package-lock JSON", data, err)
	}
	var pkgs []Package
	if len(lock.Packages) > 0 {
		// lockfileVersion 2 and 3: flat "packages" map keyed by install path.
		direct := npmDirect(lock.Packages)
		asked := npmURLSpecs(lock.Packages)
		for key, p := range lock.Packages {
			idx := strings.LastIndex(key, "node_modules/")
			if key == "" || idx < 0 {
				continue // project root or workspace member
			}
			installName := key[idx+len("node_modules/"):]
			name := installName
			if p.Name != "" {
				name = p.Name // aliased install ("foo": "npm:bar@1")
			}
			// A direct dependency is installed right under the project or a
			// workspace; a copy nested under another package is transitive.
			topLevel := strings.Count(key, "node_modules/") == 1
			pkg := Package{
				Name:          name,
				Version:       p.Version,
				License:       npmLicense(p.License),
				InstallScript: p.HasInstallScript,
				Transitive:    direct != nil && !(topLevel && direct[installName]),
				Dev:           p.Dev,
			}
			if p.Link && p.Resolved == "" {
				pkgs = append(pkgs, unreadable(name, "", "a link that does not say where to", "link"))
				continue
			}
			if p.Link {
				// A symbolic link to a folder: a workspace member or a
				// file: dependency. Folders inside the repository are
				// dropped later as the project's own code.
				pkg.Source, pkg.Version = localSource(p.Resolved)
				pkgs = append(pkgs, pkg)
				continue
			}
			var registry string
			pkg.Source, pkg.Version, registry = npmResolved(name, npmVersion(p.Version), p.Resolved, asked[installName])
			pkg.Registries, pkg.Digests = npmRegistries(registry), npmDigests(pkg.Source, p.Integrity)
			pkgs = append(pkgs, pkg)
		}
	} else {
		// lockfileVersion 1: nested "dependencies".
		var walk func(map[string]npmDepV1)
		walk = func(deps map[string]npmDepV1) {
			for name, d := range deps {
				n, v := name, npmVersion(d.Version)
				if rest, ok := strings.CutPrefix(v, "npm:"); ok {
					if at := strings.LastIndex(rest, "@"); at > 0 {
						n, v = rest[:at], rest[at+1:]
					}
				}
				switch {
				case looksLikeVersion(v):
					// The version names the registry release, but a
					// tarball URL can be installed under any version.
					p := Package{Name: n, Version: v, Dev: d.Dev}
					resolved, _ := d.Resolved.(string)
					var registry string
					p.Source, p.Version, registry = npmResolved(n, v, resolved, false)
					p.Registries, p.Digests = npmRegistries(registry), npmDigests(p.Source, d.Integrity)
					pkgs = append(pkgs, p)
				case v != "":
					// v1 writes the git URL, tarball URL or file: path
					// as the version.
					p := Package{Name: n, Dev: d.Dev}
					p.Source, p.Version = npmRef(v)
					p.Digests = npmDigests(p.Source, d.Integrity)
					pkgs = append(pkgs, p)
				default:
					pkgs = append(pkgs, Package{Name: n, Dev: d.Dev})
				}
				walk(d.Dependencies)
			}
		}
		walk(lock.Dependencies)
	}
	return pkgs, nil, nil
}

// npmDigests reads an entry's integrity. That of a git dependency is left
// out: npm packs the repository itself, and the result differs from one
// machine to the next. The commit is in the source.
func npmDigests(source, integrity string) []Digest {
	if hasAnyPrefix(source, "git+", "path:") {
		return nil
	}
	return parseSRI(integrity)
}

// npmURLSpecs returns the names that some package in the lockfile, or the
// project itself, asks for by URL, git repository or path rather than by
// version range.
func npmURLSpecs(pkgs map[string]npmPkg) map[string]bool {
	asked := map[string]bool{}
	for _, p := range pkgs {
		for _, deps := range []map[string]json.RawMessage{p.Dependencies, p.DevDependencies, p.OptionalDependencies, p.PeerDependencies} {
			for name, raw := range deps {
				var spec string
				if json.Unmarshal(raw, &spec) == nil && nonRegistrySpec(spec) {
					asked[name] = true
				}
			}
		}
	}
	return asked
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
	if unmarshalExact(raw, &obj) == nil {
		return obj.Type
	}
	return ""
}

// npmVersion writes a version as npm reads it, without the spaces, "=" and
// "v" that may come first.
func npmVersion(v string) string {
	if v == "" || '0' <= v[0] && v[0] <= '9' && v[len(v)-1] > ' ' {
		return v
	}
	t := strings.TrimSpace(v)
	if bare := strings.TrimLeft(t, "=v \t"); startsWithDigit(bare) {
		return bare
	}
	return t
}

// npmExact matches a complete version. "1.x" is a range, for which npm would
// look up some version that is not in the lockfile.
var npmExact = regexp.MustCompile(`^\d+\.\d+\.\d+(?:[-+][\w.+-]*)?$`)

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
	entries, err := parseYarnEntries(string(data))
	if err != nil {
		return nil, nil, err
	}
	pkgs := make([]Package, 0, len(entries))
	for i := range entries {
		e := &entries[i]
		if e.resolution != "" {
			return nil, nil, errors.New("entries of Yarn 1 and of a newer Yarn in one file")
		}
		for _, a := range e.asked() {
			pkgs = append(pkgs, e.pkg(a[0], a[1]))
		}
	}
	return pkgs, nil, nil
}

// asked returns the package names an entry stands for, nearly always one,
// each with the range package.json asked for. Of several, one that is not a
// version range wins.
func (e *yarnClassicEntry) asked() [][2]string {
	var out [][2]string
next:
	for _, pattern := range e.patterns {
		name, rng, _ := splitNpmSpec(pattern)
		if real, ok := strings.CutPrefix(rng, "npm:"); ok {
			// alias: "alias@npm:real@^1"
			if rn, rr, ok := splitNpmSpec(real); ok && strings.Contains(real[1:], "@") {
				name, rng = rn, rr
			}
		}
		for i := range out {
			if out[i][0] == name {
				if !nonRegistrySpec(out[i][1]) && nonRegistrySpec(rng) {
					out[i][1] = rng
				}
				continue next
			}
		}
		out = append(out, [2]string{name, rng})
	}
	return out
}

// pkg turns a Yarn 1 entry into a package. The range is what package.json
// asked for; it shows git, URL and path dependencies even when "resolved"
// looks like a registry tarball.
func (e *yarnClassicEntry) pkg(name, rng string) Package {
	p := Package{Name: name, Version: npmVersion(e.version)}
	if hasAnyPrefix(rng, "file:", "link:", "portal:", "workspace:") {
		p.Source, p.Version = sourceFor(rng)
		return p
	}
	var registry string
	p.Source, p.Version, registry = npmResolved(name, p.Version, e.resolved, nonRegistrySpec(rng))
	p.Registries, p.Digests = npmRegistries(registry), npmDigests(p.Source, e.integrity)
	if _, sum, _ := strings.Cut(e.resolved, "#"); len(sum) == 40 && !strings.HasPrefix(p.Source, "git+") {
		p.Digests = append(p.Digests, Digest{Algo: "sha1", Value: sum})
	}
	if p.Source == "" && e.resolved == "" && nonRegistrySpec(rng) {
		p.Source, p.Version = npmRef(rng)
	}
	return p
}

type yarnBerryEntry struct {
	Version    string `yaml:"version"`
	Resolution string `yaml:"resolution"`
	Checksum   string `yaml:"checksum"`
	// Resolved is what Yarn 1 writes. A newer Yarn does not read it.
	Resolved yaml.Node `yaml:"resolved"`
	// Workspace entries list the project's direct dependencies.
	Dependencies         map[string]string `yaml:"dependencies"`
	DevDependencies      map[string]string `yaml:"devDependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
	PeerDependencies     map[string]string `yaml:"peerDependencies"`
}

func parseYarnBerry(data []byte) ([]Package, []string, error) {
	var doc map[string]yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, nil, invalid("yarn.lock", data, err)
	}
	var pkgs []Package
	var direct map[string]bool
	var wsDeps [][2]string          // workspace dependencies: name, range
	resolved := map[string]string{} // descriptor -> name@version
	var metadata struct {
		CacheKey string `yaml:"cacheKey"`
	}
	if node, ok := doc["__metadata"]; ok {
		_ = node.Decode(&metadata) // only needed to compare checksums
	}
	for key, node := range doc {
		if key == "__metadata" {
			continue
		}
		var e yarnBerryEntry
		if err := node.Decode(&e); err != nil {
			return nil, nil, fmt.Errorf("invalid yarn.lock: an entry has the wrong shape%s", atLine(data, err))
		}
		if !e.Resolved.IsZero() {
			return nil, nil, errors.New("invalid yarn.lock: entries of Yarn 1 and of a newer Yarn in one file")
		}
		name, ref, _ := splitNpmSpec(e.Resolution)
		if strings.HasPrefix(ref, "workspace:") {
			if direct == nil {
				direct = map[string]bool{}
			}
			for _, deps := range []map[string]string{e.Dependencies, e.DevDependencies, e.OptionalDependencies, e.PeerDependencies} {
				for name, rng := range deps {
					wsDeps = append(wsDeps, [2]string{name, rng})
				}
			}
			continue
		}
		p, err := yarnBerryPackage(name, ref, 0)
		if err != nil {
			return nil, nil, err
		}
		if e.Resolution == "" {
			p = unreadable("", "", "an entry without a resolution", key)
		}
		if !hasAnyPrefix(p.Source, "git+", "path:", Unreadable) && !strings.HasPrefix(ref, "patch:") {
			p.Digests = yarnBerryDigests(e.Checksum, metadata.CacheKey)
		}
		pkgs = append(pkgs, p)
		// The key lists the descriptors this resolution satisfies:
		// "foo@npm:^1.0.0, foo@npm:^1.2.0".
		for _, d := range strings.Split(key, ",") {
			resolved[strings.Trim(strings.TrimSpace(d), `"`)] = p.Name + "@" + p.Version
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
	return pkgs, nil, nil
}

// yarnBerryDigests reads a checksum, "10c0/<hex>" or just "<hex>". It is the
// hash of the zip archive Yarn makes of the package, which depends on the
// cache key, so only checksums with the same key compare.
func yarnBerryDigests(checksum, cacheKey string) []Digest {
	if checksum == "" {
		return nil
	}
	if key, sum, ok := strings.Cut(checksum, "/"); ok {
		cacheKey, checksum = key, sum
	}
	return []Digest{{Algo: "yarn:" + cacheKey, Value: checksum}}
}

// maxYarnPatches is how many patches of a patch are followed.
const maxYarnPatches = 10

// yarnBerryPackage reads the parts of a Yarn 2+ resolution: "npm:1.0.0", or
// for a package that is not from the registry
// "https://github.com/x/y.git#commit=<sha>", "https://host/x.tgz",
// "file:x.tgz::locator=...", "link:../x::locator=..." or
// "portal:../x::locator=...". "patch:x@npm%3A1.0.0#<patch file>" is package x
// with a patch from the repository applied, and is reported as x.
func yarnBerryPackage(name, ref string, patches int) (Package, error) {
	ref, params, _ := strings.Cut(ref, "::") // ::locator=root%40workspace%3A.
	p := Package{Name: name}
	switch refScheme(ref) {
	case "npm":
		p.Version = ref[len("npm:"):]
		if params != "" {
			// "1.0.0::__archiveUrl=<encoded URL>" when the registry serves the
			// tarball from an unusual place. Yarn downloads from that URL.
			q, err := url.ParseQuery(params)
			if err != nil {
				return p, errors.New("a resolution has parameters that cannot be read")
			}
			var registry string
			p.Source, p.Version, registry = npmResolved(name, p.Version, q.Get("__archiveUrl"), false)
			p.Registries = npmRegistries(registry)
		}
	case "patch":
		inner, _, _ := strings.Cut(ref[len("patch:"):], "#")
		inner, err := url.PathUnescape(inner)
		n, r, _ := splitNpmSpec(inner)
		if err != nil || r == "" || patches == maxYarnPatches {
			return unreadable(name, "", "a patch of something depdelta cannot read", ref), nil
		}
		return yarnBerryPackage(n, r, patches+1)
	case "exec":
		return unreadable(name, "", "built by a script (exec:)", ref), nil
	case "link", "portal":
		_, dir, _ := strings.Cut(ref, ":")
		p.Source, p.Version = sourceFor("link:" + yarnWorkspacePath(params, dir))
	case "file":
		p.Source, p.Version = sourceFor("file:" + yarnWorkspacePath(params, ref[len("file:"):]))
	case "":
		if !isGitRef(ref) {
			return unreadable(name, "", "a source depdelta does not know", ref), nil
		}
		fallthrough
	default:
		p.Source, p.Version = sourceFor(ref)
	}
	return p, nil
}

// yarnWorkspacePath makes a relative link:, portal: or file: path, which
// Yarn reads from the workspace in the resolution's locator parameter
// ("locator=sub%40workspace%3Apackages%2Fsub"), relative to the lockfile
// instead. Other paths, and those of the root workspace, stay as written.
func yarnWorkspacePath(params, p string) string {
	q, err := url.ParseQuery(params)
	if err != nil {
		return p
	}
	loc := q.Get("locator")
	i := strings.LastIndex(loc, "@workspace:")
	if i < 0 {
		return p
	}
	ws := loc[i+len("@workspace:"):]
	if ws == "" || ws == "." || p == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") || (len(p) > 1 && p[1] == ':') {
		return p
	}
	return path.Join(ws, p)
}

// ---- pnpm-lock.yaml (lockfile v5, v6 and v9) ----

// pnpmEntry is one package of a pnpm lockfile. Registry packages have only
// an integrity hash as their resolution; others say where they come from.
type pnpmEntry struct {
	Name       string         `yaml:"name"`
	Version    string         `yaml:"version"`
	Resolution pnpmResolution `yaml:"resolution"`
	// Dev (v5, v6) is true when only devDependencies need the package,
	// false when only the rest does, and absent when both do.
	Dev *bool `yaml:"dev"`
}

type pnpmResolution struct {
	Integrity string `yaml:"integrity"`
	Tarball   string `yaml:"tarball"`
	Type      string `yaml:"type"` // git, directory, binary, variations
	Repo      string `yaml:"repo"`
	Commit    string `yaml:"commit"`
	Directory string `yaml:"directory"`
	// A runtime (node@runtime:22.0.0) is an archive for each platform.
	URL      string `yaml:"url"`
	Variants []struct {
		Resolution pnpmResolution `yaml:"resolution"`
	} `yaml:"variants"`
}

type pnpmLock struct {
	Version  any                  `yaml:"lockfileVersion"` // 5.4, or "9.0"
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
		if real, _, ok := pnpmAlias(ver); ok {
			return real // real-name@file:path
		}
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

// pnpmID is "name@version" for a package entry, or "" when it is not
// installed from the registry.
func pnpmID(key string, e pnpmEntry, v9 bool) string {
	if p := pnpmPackage(key, e, v9); p.Source == "" {
		return p.Name + "@" + p.Version
	}
	return ""
}

// v9 reports whether the document has the layout of pnpm 9 and later.
func (l *pnpmLock) v9() bool { return strings.HasPrefix(fmt.Sprint(l.Version), "9") }

// scopes sorts one pnpm document's packages into those only development
// needs (dev) and those something else needs (runtime), by "name@version".
// A package in neither is not reachable from the project (pnpm itself, in
// the document that locks it).
func (l *pnpmLock) scopes() (dev, runtime map[string]bool) {
	dev, runtime = map[string]bool{}, map[string]bool{}
	if l.Snapshots == nil {
		// v5 and v6 record it on each package.
		for k, e := range l.Packages {
			if id := pnpmID(k, e, l.v9()); id != "" {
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
			if id := pnpmID(k, e, l.v9()); id != "" {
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
// alias ("bar@1.0.0", "bar@file:../bar") is itself the key. A workspace link
// has no snapshot; follow is false for it, since the linked importer is a
// root of its own.
func pnpmSnapshotKey(name, ver string) (key string, follow bool) {
	if ver == "" || strings.HasPrefix(ver, "link:") {
		return "", false
	}
	if _, _, ok := pnpmAlias(ver); ok {
		return ver, true
	}
	return name + "@" + ver, true
}

// pnpmAlias splits a dependency reference that names another package,
// "bar@1.0.0(peer@2.0.0)", "@scope/bar@1.0.0" or "bar@file:../bar", rather
// than a version, URL or path of its own (which may hold an "@" too, as in
// "git+https://git@host/x").
func pnpmAlias(ver string) (name, ref string, ok bool) {
	plain, _, _ := strings.Cut(ver, "(")
	name, ref, _ = splitNpmSpec(plain)
	if ref == "" || strings.Contains(name, ":") || (strings.Contains(name, "/") && !strings.HasPrefix(name, "@")) {
		return "", "", false
	}
	return name, ref, true
}

func parsePnpm(data []byte) ([]Package, []string, error) {
	// pnpm 11+ writes two YAML documents: one locking pnpm itself, then the
	// project's lockfile. Read them all.
	var pkgs []Package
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
			return nil, nil, invalid("pnpm-lock.yaml", data, err)
		}
		for k, e := range lock.Packages {
			if urls := e.Resolution.archives(); len(urls) > 0 {
				pkgs = append(pkgs, pnpmRuntime(k, e, urls)...)
			} else {
				pkgs = append(pkgs, pnpmPackage(k, e, lock.v9()))
			}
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
	for i, p := range pkgs {
		if p.Source == "" {
			id := p.Name + "@" + p.Version
			pkgs[i].Dev = dev[id] && !runtime[id]
		}
	}
	markTransitive(pkgs, direct)
	return pkgs, nil, nil
}

// archives lists the downloads of a runtime or another binary.
func (r pnpmResolution) archives() []pnpmResolution {
	var out []pnpmResolution
	if r.URL != "" {
		out = append(out, r)
	}
	for _, v := range r.Variants {
		v.Resolution.URL = cmp.Or(v.Resolution.URL, v.Resolution.Tarball, v.Resolution.Repo, "unknown:variant")
		out = append(out, v.Resolution)
	}
	return out
}

// pnpmRuntime makes a package for each place a binary downloads from. Its
// archives for different platforms are normally in one folder.
func pnpmRuntime(key string, e pnpmEntry, archives []pnpmResolution) []Package {
	name, ref, _ := splitNpmSpec(strings.TrimPrefix(key, "/"))
	byFolder := map[string]*Package{}
	for _, a := range archives {
		source, _ := urlSource(a.URL)
		folder := source[:strings.LastIndex(source, "/")+1]
		p := byFolder[folder]
		if p == nil {
			p = &Package{Name: name, Version: ref + " (" + folder + ")", Source: source}
			byFolder[folder] = p
		}
		p.Source = min(p.Source, source)
		p.Digests = union(p.Digests, parseSRI(a.Integrity))
	}
	out := make([]Package, 0, len(byFolder))
	for _, p := range byFolder {
		out = append(out, *p)
	}
	return out
}

// pnpmPackage reads one entry of a pnpm lockfile. A git, directory or
// tarball resolution makes it a non-registry package; so does a key whose
// version part is a URL or path (v9: "foo@https://host/foo.tgz",
// "foo@file:../foo").
func pnpmPackage(key string, e pnpmEntry, v9 bool) Package {
	name, version := parsePnpmKey(key)
	// specAsked is true when package.json asked for a URL or path. In v9
	// the key's version part says so; v5 and v6 write the package's own
	// name and version in the entry, with a key that is not name@version
	// ("@evil.example/foo/-/foo-1.0.0.tgz") when the manifest asked for a URL.
	specAsked := name == "" || !looksLikeVersion(version)
	// Without a tarball URL pnpm downloads what the key names, and pnpm 9
	// takes the name from the key in any case.
	byKey := !specAsked && (v9 || e.Resolution.Tarball == "")
	if e.Name != "" && e.Version != "" && !byKey {
		specAsked = specAsked || name != e.Name || version != e.Version
		name, version = e.Name, e.Version
	}
	if name == "" {
		// v9 keys of non-registry packages: name@<url or path>.
		k := strings.TrimPrefix(key, "/")
		if i := strings.Index(k, "("); i >= 0 {
			k = k[:i]
		}
		if n, _, ok := splitNpmSpec(k); ok && n != k {
			name = n
		}
	}
	if name == "" {
		return unreadable("", "", "the entry does not say what it is", key)
	}
	r := e.Resolution
	p := Package{Name: name, Version: version}
	switch {
	case r.Type != "" && r.Type != "git" && r.Type != "directory":
		return unreadable(name, version, "a kind of source depdelta does not know", key)
	case r.Type == "git":
		p.Source, p.Version = gitSource(r.Repo, r.Commit)
	case r.Type == "directory":
		p.Source, p.Version = "path:"+r.Directory, "path:"+r.Directory
	case r.Tarball != "":
		var registry string
		tarball := normalRef(r.Tarball)
		relative := refScheme(tarball) == ""
		if relative {
			// pnpm resolves it against the registry it is set up with, as in a
			// web page: "//host/x" is another host.
			tarball = strings.ReplaceAll(tarball, `\`, "/")
			if strings.HasPrefix(tarball, "//") {
				tarball = normalRef("https:" + tarball)
			} else {
				tarball = npmRegistryURL + "/" + strings.TrimPrefix(tarball, "/")
			}
		}
		p.Source, p.Version, registry = npmResolved(name, version, tarball, specAsked)
		if !relative {
			p.Registries = npmRegistries(registry)
		}
	case !looksLikeVersion(version):
		// A key such as "foo@file:../foo" without a resolution saying more.
		_, ref, _ := splitNpmSpec(strings.TrimPrefix(key, "/"))
		p.Source, p.Version = npmRef(ref)
	}
	p.Digests = npmDigests(p.Source, r.Integrity)
	return p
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
