package lockfile

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// ---- requirements.txt ----

var pinnedReq = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?===?([A-Za-z0-9][A-Za-z0-9._+!-]*)$`)

func parseRequirements(data []byte) ([]Package, []string, error) {
	var pkgs []Package
	unpinned, other := 0, 0
	var index pipIndexes
	text := pipDecode(data)
	for _, l := range pipLogicalLines(text) {
		if strings.HasPrefix(l, "-") {
			for _, o := range parsePipOptions(l) {
				switch o.name {
				case "--editable":
					if p, ok := pipDirect("", o.value); ok {
						pkgs = append(pkgs, p)
					} else {
						other++
					}
				case "--requirement", "--constraint":
					other++
				default:
					index.option(o)
				}
			}
			continue
		}
		options := ""
		if i := strings.Index(l, " -"); i >= 0 {
			l, options = l[:i], l[i:] // per-requirement options such as --hash
		}
		if i := strings.Index(l, ";"); i >= 0 && !strings.Contains(l, "://") {
			l = l[:i] // environment marker
		} else if i := strings.Index(l, " ;"); i >= 0 {
			l = l[:i] // a marker after a URL must follow a space
		}
		l = strings.TrimSpace(l)
		if name, ref, ok := strings.Cut(l, "@"); ok && strings.Contains(ref, ":") || strings.Contains(l, "://") || hasAnyPrefix(l, ".", "/") {
			// A direct reference: "name @ URL", a bare URL or a local path.
			if !ok || strings.Contains(name, "://") || hasAnyPrefix(l, ".", "/") {
				name, ref = "", l
			}
			if p, ok := pipDirect(strings.TrimSpace(name), strings.TrimSpace(ref)); ok {
				pkgs = append(pkgs, p)
			} else {
				other++
			}
			continue
		}
		l = strings.Join(strings.Fields(l), "")
		m := pinnedReq.FindStringSubmatch(l)
		if m == nil {
			unpinned++
			continue
		}
		pkgs = append(pkgs, Package{Name: normalizePyPI(m[1]), Version: m[3], Digests: pipHashes(options)})
	}
	registries := index.registries()
	for i := range pkgs {
		if pkgs[i].Source == "" {
			pkgs[i].Registries = registries
		}
	}
	var warnings []string
	if unpinned > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s without an exact == pin", plural(unpinned, "requirement")))
	}
	if other > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s (includes, or references without a package name)", plural(other, "line")))
	}
	if m := pipCoding.FindStringSubmatch(text); m != nil {
		switch strings.ReplaceAll(strings.ToLower(m[1]), "_", "-") {
		case "utf-8", "utf8", "ascii", "us-ascii", "latin-1", "iso-8859-1":
		default:
			warnings = append(warnings, "the file declares an encoding other than UTF-8 in a comment, which pip follows; it was read as UTF-8, so entries may be missing")
		}
	}
	return pkgs, warnings, nil
}

// pipIndexes collects the package indexes a requirements file names. They
// apply to every package in it.
type pipIndexes struct {
	main    string // --index-url: the last one counts
	extra   []string
	noIndex bool
}

func (x *pipIndexes) option(o pipOption) {
	switch o.name {
	case "--index-url", "--pypi-url":
		x.main = o.value
	case "--extra-index-url":
		x.extra = append(x.extra, o.value)
	case "--find-links":
		// A local folder of archives is as good as the file that names it.
		if strings.Contains(o.value, "://") {
			x.extra = append(x.extra, o.value)
		}
	case "--no-index":
		x.noIndex = true
	}
}

// registries lists the indexes pip may install from: PyPI, unless the file
// says otherwise. (A pip.conf may name another, which depdelta cannot see.)
func (x *pipIndexes) registries() []string {
	var out []string
	switch {
	case x.main != "":
		out = append(out, registryURL(x.main))
	case !x.noIndex:
		out = append(out, pypiURL)
	}
	for _, u := range x.extra {
		out = union(out, []string{registryURL(u)})
	}
	return out
}

// pipHashes reads the --hash options after a requirement.
func pipHashes(options string) []Digest {
	n := strings.Count(options, "--hash")
	if n == 0 {
		return nil
	}
	out := make([]Digest, 0, n)
	for f := range strings.FieldsSeq(options) {
		// "--hash=sha256:<hex>" or "--hash sha256:<hex>"
		f = strings.Trim(strings.TrimPrefix(f, "--hash="), `"'`)
		if strings.HasPrefix(f, "-") {
			continue
		}
		if d, ok := hashDigest(f, ""); ok {
			out = append(out, d)
		}
	}
	return out
}

// pipDirect reads a direct reference: a VCS URL ("git+https://host/x.git@<rev>"),
// an archive URL or a local path. Without a name ("name @ URL"), the name
// comes from "#egg=name", or from an archive's file name.
func pipDirect(name, ref string) (Package, bool) {
	ref, frag, _ := strings.Cut(ref, "#")
	for _, kv := range strings.Split(frag, "&") {
		if egg, ok := strings.CutPrefix(kv, "egg="); ok && name == "" {
			name = egg
		}
	}
	if i := strings.Index(name, "["); i >= 0 {
		name = name[:i] // extras
	}
	var p Package
	switch {
	case hasAnyPrefix(ref, "git+", "hg+", "svn+", "bzr+"):
		// The revision follows the last "@" in the path: url@rev.
		repo, rev := ref, ""
		if scheme := strings.Index(ref, "://"); scheme >= 0 {
			if at := strings.LastIndex(ref, "@"); at > scheme+3 && !strings.Contains(ref[at:], "/") {
				repo, rev = ref[:at], ref[at+1:]
			}
		}
		if !strings.HasPrefix(ref, "git+") {
			repo = "git+" + repo // the same description for every VCS
		}
		p.Source, p.Version = gitSource(repo, rev)
	case hasAnyPrefix(ref, "http://", "https://"):
		p.Source, p.Version = urlSource(ref)
	default:
		p.Source, p.Version = localSource(ref)
	}
	if name == "" {
		name = archiveName(SourcePath(p.Source))
	}
	if name == "" && IsLocalSource(p.Source) {
		// "-e ." and the like: the project itself, which is dropped as
		// the project's own code unless the folder is outside.
		name = p.Source
	}
	if name == "" {
		return Package{}, false
	}
	p.Name = normalizePyPI(name)
	return p, true
}

// archiveName guesses the project name of a reference without one: the
// part before the version of a wheel or sdist file name
// (name-1.0-py3-none-any.whl, name-1.0.tar.gz), or else the last segment
// of the path, the folder a local project is in. It returns "" when there
// is nothing to go on.
func archiveName(p string) string {
	p = strings.TrimRight(p, "/\\")
	if i := strings.LastIndexAny(p, "/\\"); i >= 0 {
		p = p[i+1:]
	}
	if p == "" || p == "." || p == ".." {
		return ""
	}
	if !isArchive(p) {
		return p
	}
	name, _, _ := strings.Cut(p, "-")
	return name
}

// ---- Pipfile.lock ----

func parsePipfile(data []byte) ([]Package, []string, error) {
	var lock map[string]json.RawMessage
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, nil, invalid("Pipfile.lock JSON", data, err)
	}
	var meta struct {
		Sources []struct {
			Name string `json:"name"`
			URL  string `json:"url"`
		} `json:"sources"`
	}
	if raw, ok := lock["_meta"]; ok {
		if err := unmarshalExact(raw, &meta); err != nil {
			return nil, nil, invalid(`"_meta" section`, nil, err)
		}
	}
	// A package without an index comes from the first source.
	registries := map[string][]string{}
	for i, s := range meta.Sources {
		if r := []string{registryURL(s.URL)}; s.URL != "" {
			registries[s.Name] = r
			if i == 0 {
				registries[""] = r
			}
		}
	}
	sections := make([]string, 0, len(lock))
	for section := range lock {
		if section != "_meta" {
			sections = append(sections, section)
		}
	}
	sort.Strings(sections)
	var pkgs []Package
	skipped := 0
	// Besides "default" and "develop" there is one section for each custom
	// category of the Pipfile ([docs]).
	for _, section := range sections {
		var deps map[string]struct {
			Version string   `json:"version"`
			Git     string   `json:"git"`
			Ref     string   `json:"ref"`
			Path    string   `json:"path"`
			File    string   `json:"file"`
			Index   string   `json:"index"`
			Hashes  []string `json:"hashes"`
		}
		if err := unmarshalExact(lock[section], &deps); err != nil {
			// The name of a custom section is text of the file: leave it out.
			what := "section of a custom category"
			if section == "default" || section == "develop" {
				what = section + " section"
			}
			return nil, nil, invalid(what, nil, err)
		}
		for name, d := range deps {
			p := Package{Name: normalizePyPI(name), Dev: section == "develop"}
			switch {
			case d.Git != "":
				p.Source, p.Version = gitSource(d.Git, d.Ref)
			case d.File != "" && hasAnyPrefix(d.File, "http://", "https://"):
				p.Source, p.Version = urlSource(d.File)
			case d.File != "":
				p.Source, p.Version = localSource(d.File)
			case d.Path != "":
				p.Source, p.Version = localSource(d.Path)
			default:
				v, ok := strings.CutPrefix(d.Version, "==")
				if !ok || v == "" {
					skipped++
					continue
				}
				p.Version = strings.TrimPrefix(v, "=")
				p.Registries = registries[d.Index]
				for _, h := range d.Hashes {
					if h, ok := hashDigest(h, ""); ok {
						p.Digests = append(p.Digests, h)
					}
				}
			}
			// "develop" holds the [dev-packages]; one also in another
			// section is needed at runtime, which dedupe settles.
			pkgs = append(pkgs, p)
		}
	}
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s without a pinned version", plural(skipped, "package")))
	}
	return pkgs, warnings, nil
}

// ---- poetry.lock ----

func parsePoetry(data []byte) ([]Package, []string, error) {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			// Category (Poetry before 1.5) is "main" or "dev"; Groups
			// (Poetry 2) lists the dependency groups that need the package.
			Category string   `toml:"category"`
			Groups   []string `toml:"groups"`
			Source   struct {
				Type              string `toml:"type"`
				URL               string `toml:"url"`
				Reference         string `toml:"reference"`
				ResolvedReference string `toml:"resolved_reference"`
			} `toml:"source"`
			// Files lists {file, hash}. Poetry before 1.3 keeps them in
			// [metadata.files] instead. Left undecoded, which is faster.
			Files any `toml:"files"`
		} `toml:"package"`
		Metadata struct {
			Files map[string]any `toml:"files"`
		} `toml:"metadata"`
	}
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, nil, invalid("poetry.lock", data, err)
	}
	var pkgs []Package
	skipped := 0
	registries := registryCache{}
	for _, p := range lock.Package {
		pkg := Package{Name: normalizePyPI(p.Name), Version: p.Version, Dev: poetryDev(p.Category, p.Groups)}
		src := p.Source
		if src.Type == "" || src.Type == "legacy" {
			// "legacy" is any package index; without a source it is PyPI.
			u := src.URL
			if u == "" {
				u = pypiURL
			}
			pkg.Registries = registries.get(u)
			files := p.Files
			if files == nil {
				files = lock.Metadata.Files[p.Name]
			}
			_, pkg.Digests = pythonFiles(files, "file")
		}
		switch src.Type {
		case "", "legacy":
		case "git":
			ref := src.ResolvedReference
			if ref == "" {
				ref = src.Reference
			}
			pkg.Source, pkg.Version = gitSource(src.URL, ref)
		case "url":
			pkg.Source, pkg.Version = urlSource(src.URL)
		case "file":
			pkg.Source, pkg.Version = "file:"+src.URL, "file:"+src.URL
		case "directory":
			pkg.Source, pkg.Version = "path:"+src.URL, "path:"+src.URL
		default:
			skipped++
			continue
		}
		if pkg.Version == "" {
			skipped++
			continue
		}
		pkgs = append(pkgs, pkg)
	}
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s from an unknown kind of source", plural(skipped, "package")))
	}
	return pkgs, warnings, nil
}

// pythonFiles reads the archives a poetry.lock or uv.lock lists for a
// package, as the TOML decoder left them: tables with a hash and, under
// nameKey, the file's name or URL. It also returns the hosts, other than
// PyPI's own, that URLs lead to.
func pythonFiles(files any, nameKey string) (hosts []string, digests []Digest) {
	add := func(f map[string]any) {
		name, _ := f[nameKey].(string)
		if nameKey == "url" {
			if !strings.HasPrefix(name, "https://files.pythonhosted.org/") && strings.Contains(name, "://") {
				if h := SourceHost(cleanURL(name)); h != "" {
					hosts = union(hosts, []string{"https://" + h})
				} else {
					hosts = union(hosts, []string{registryURL(name)})
				}
			}
			name, _, _ = strings.Cut(name, "#")
			name, _, _ = strings.Cut(name, "?")
			name = name[strings.LastIndex(name, "/")+1:]
		}
		if hash, ok := f["hash"].(string); ok {
			if d, ok := hashDigest(hash, name); ok {
				digests = append(digests, d)
			}
		}
	}
	switch list := files.(type) {
	case map[string]any:
		add(list)
	case []map[string]any:
		digests = make([]Digest, 0, len(list))
		for _, f := range list {
			add(f)
		}
	case []any:
		digests = make([]Digest, 0, len(list))
		for _, f := range list {
			if f, ok := f.(map[string]any); ok {
				add(f)
			}
		}
	}
	return hosts, digests
}

// poetryDev reports whether a poetry.lock entry is needed only outside the
// main group: category "dev" in old lockfiles, or a groups list without
// "main" in new ones. Anything else (both missing, or "main" present)
// counts as runtime.
func poetryDev(category string, groups []string) bool {
	if len(groups) > 0 {
		for _, g := range groups {
			if g == "main" {
				return false
			}
		}
		return true
	}
	return category == "dev"
}

// ---- uv.lock ----

type uvDep struct {
	Name string `toml:"name"`
	// Version is set when the lockfile holds more than one version of
	// the dependency.
	Version string `toml:"version"`
}

type uvPackage struct {
	Name    string         `toml:"name"`
	Version string         `toml:"version"`
	Source  map[string]any `toml:"source"`
	// Sdist is {url, hash} and Wheels a list of them, left undecoded.
	Sdist  any `toml:"sdist"`
	Wheels any `toml:"wheels"`
	// The project's own entries list its direct dependencies.
	Dependencies         []uvDep            `toml:"dependencies"`
	OptionalDependencies map[string][]uvDep `toml:"optional-dependencies"`
	DevDependencies      map[string][]uvDep `toml:"dev-dependencies"`
}

// local reports whether the entry is a project of the workspace itself.
func (p uvPackage) local() bool { return hasAnyKey(p.Source, "virtual", "editable") }

func parseUv(data []byte) ([]Package, []string, error) {
	var lock struct {
		Package []uvPackage `toml:"package"`
	}
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, nil, invalid("uv.lock", data, err)
	}
	var pkgs []Package
	var direct map[string]bool
	skipped := 0
	registries := registryCache{}
	for _, p := range lock.Package {
		if p.local() {
			if direct == nil {
				direct = map[string]bool{}
			}
			groups := [][]uvDep{p.Dependencies}
			for _, g := range p.OptionalDependencies {
				groups = append(groups, g)
			}
			for _, g := range p.DevDependencies {
				groups = append(groups, g)
			}
			for _, g := range groups {
				for _, d := range g {
					direct[normalizePyPI(d.Name)] = true
				}
			}
		}
		pkg := Package{Name: normalizePyPI(p.Name), Version: p.Version}
		str := func(key string) string { s, _ := p.Source[key].(string); return s }
		switch {
		case hasAnyKey(p.Source, "registry"):
			if p.Version == "" {
				skipped++
				continue
			}
			pkg.Registries, pkg.Digests = uvRegistries(p, registries.get(str("registry")))
		case hasAnyKey(p.Source, "virtual"):
			continue // the project itself
		case str("git") != "":
			// https://github.com/x/y?rev=main#<commit>
			repo, commit, _ := strings.Cut(str("git"), "#")
			pkg.Source, pkg.Version = gitSource(repo, commit)
		case str("url") != "":
			pkg.Source, pkg.Version = urlSource(str("url"))
		case str("path") != "":
			pkg.Source, pkg.Version = "file:"+str("path"), "file:"+str("path")
		case str("directory") != "":
			pkg.Source, pkg.Version = "path:"+str("directory"), "path:"+str("directory")
		case str("editable") != "":
			// Workspace members are editable folders inside the
			// repository, dropped later as the project's own code.
			pkg.Source, pkg.Version = "path:"+str("editable"), "path:"+str("editable")
		default:
			skipped++
			continue
		}
		pkgs = append(pkgs, pkg)
	}
	markTransitive(pkgs, direct)
	markUvDev(pkgs, lock.Package)
	var warnings []string
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s from an unknown kind of source", plural(skipped, "package")))
	}
	return pkgs, warnings, nil
}

// archiveHosts are hosts that well-known indexes serve their archives from.
var archiveHosts = map[string]string{"download.pytorch.org": "download-r2.pytorch.org"}

// uvRegistries lists the index of a registry package and any other hosts
// its archives are on, since uv downloads them from the URLs in the
// lockfile, and the hashes of the archives.
func uvRegistries(p uvPackage, index []string) ([]string, []Digest) {
	hosts, digests := pythonFiles(p.Wheels, "url")
	more, sdist := pythonFiles(p.Sdist, "url")
	registries := index
	for _, h := range append(hosts, more...) {
		if from := SourceHost(index[0]); SourceHost(h) != from && SourceHost(h) != archiveHosts[from] {
			registries = union(registries, []string{h})
		}
	}
	return registries, append(digests, sdist...)
}

// markUvDev marks the packages that only the workspace projects' dev
// dependency groups need. It walks the dependency graph twice: from the
// projects' dependencies and extras, and from their dev groups. A package
// the second walk reaches and the first does not is dev-only. Extras of
// every package are followed, so the runtime walk may reach more than is
// installed, never less. If a runtime dependency names a package the
// lockfile does not hold, the graph is incomplete and nothing is marked.
func markUvDev(pkgs []Package, entries []uvPackage) {
	byName := map[string][]int{}
	for i, e := range entries {
		n := normalizePyPI(e.Name)
		byName[n] = append(byName[n], i)
	}
	walk := func(roots []uvDep) (map[int]bool, bool) {
		seen := map[int]bool{}
		complete := true
		queue := roots
		for len(queue) > 0 {
			d := queue[0]
			queue = queue[1:]
			found := false
			for _, i := range byName[normalizePyPI(d.Name)] {
				if d.Version != "" && entries[i].Version != d.Version {
					continue
				}
				found = true
				if seen[i] {
					continue
				}
				seen[i] = true
				queue = append(queue, entries[i].Dependencies...)
				for _, g := range entries[i].OptionalDependencies {
					queue = append(queue, g...)
				}
			}
			complete = complete && found
		}
		return seen, complete
	}
	var runtimeRoots, devRoots []uvDep
	for _, e := range entries {
		if !e.local() {
			continue
		}
		runtimeRoots = append(runtimeRoots, uvDep{Name: e.Name, Version: e.Version})
		for _, g := range e.DevDependencies {
			devRoots = append(devRoots, g...)
		}
	}
	if len(devRoots) == 0 {
		return
	}
	runtime, complete := walk(runtimeRoots)
	if !complete {
		return
	}
	dev, _ := walk(devRoots)
	devOnly := map[string]bool{}
	for i := range dev {
		if !runtime[i] {
			devOnly[normalizePyPI(entries[i].Name)+"@"+entries[i].Version] = true
		}
	}
	for i := range pkgs {
		pkgs[i].Dev = devOnly[pkgs[i].Name+"@"+pkgs[i].Version]
	}
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}
