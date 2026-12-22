package lockfile

import (
	"cmp"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

// ---- requirements.txt ----

var pinnedReq = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?===?([A-Za-z0-9][A-Za-z0-9._+!-]*)$`)

func parseRequirements(data []byte) ([]Package, []string, error) {
	var pkgs []Package
	var index pipIndexes
	text := pipDecode(data)
	for _, l := range pipLogicalLines(text) {
		if strings.HasPrefix(l, "-") {
			for _, o := range parsePipOptions(l) {
				switch o.name {
				case "--editable":
					pkgs = append(pkgs, pipDirect("", o.value))
				case "--requirement", "--constraint":
					pkgs = append(pkgs, pipInclude(o))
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
		name, ref, direct := strings.Cut(l, "@")
		name = strings.TrimSpace(name)
		switch {
		case direct && pipName.FindString(name) == name:
			// A direct reference: "name @ URL".
			pkgs = append(pkgs, pipDirect(name, strings.TrimSpace(ref)))
			continue
		case strings.ContainsAny(l, `/\`), strings.HasPrefix(l, "."), refScheme(l) != "", isArchive(l):
			// A bare URL or a local path.
			pkgs = append(pkgs, pipDirect("", l))
			continue
		}
		l = strings.Join(strings.Fields(l), "")
		m := pinnedReq.FindStringSubmatch(l)
		if m == nil {
			name = pipName.FindString(l)
			spec := strings.TrimPrefix(l, name)
			if name == "" {
				name = l
			}
			pkgs = append(pkgs, unreadable(normalizePyPI(name), "", "no exact version, pip installs the newest one that fits", cmp.Or(spec, "any version")))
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
	if m := pipCoding.FindStringSubmatch(text); m != nil {
		switch strings.ReplaceAll(strings.ToLower(m[1]), "_", "-") {
		case "utf-8", "utf8", "ascii", "us-ascii", "latin-1", "iso-8859-1":
		default:
			warnings = append(warnings, "the file declares an encoding other than UTF-8 in a comment, which pip follows; it was read as UTF-8, so entries may be missing")
		}
	}
	return pkgs, warnings, nil
}

// pipName matches a project name and its extras at the start of a requirement.
var pipName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:\s*\[[^\]]*\])?`)

// includedFile marks the Source of an include until dropKnownIncludes sees it.
const includedFile = "include:"

// pipInclude reads "-r file" or "-c file", which add the requirements or
// constraints of another file or URL.
func pipInclude(o pipOption) Package {
	if s := refScheme(o.value); s != "" && s != "file" {
		p := pipDirect("", o.value)
		p.Name = o.name + " " + p.Version
		return p
	}
	return Package{Name: o.name + " " + o.value, Version: o.value, Source: includedFile + o.value}
}

// dropKnownIncludes removes included files that depdelta finds by their name
// and compares on their own. Others are reported when they are new.
func dropKnownIncludes(lockPath string, pkgs []Package) (kept []Package, dropped int) {
	kept = pkgs[:0]
	for _, p := range pkgs {
		if file, ok := strings.CutPrefix(p.Source, includedFile); ok {
			full := path.Join(path.Dir(strings.ReplaceAll(lockPath, `\`, "/")), file)
			if _, known := Detect(full); known && !Vendored(full) && refScheme(file) == "" && insideRepo(lockPath, file) {
				dropped++
				continue
			}
			p.Source = Unreadable + "an included file that depdelta does not recognize as requirements by its name"
		}
		kept = append(kept, p)
	}
	return kept, dropped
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
func pipDirect(name, ref string) Package {
	ref = normalRef(ref)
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
	default:
		p.Source, p.Version = pipSource(ref)
	}
	if name == "" {
		name = archiveName(SourcePath(p.Source))
	}
	if name == "" && IsLocalSource(p.Source) {
		// "-e ." and the like: the project itself, which is dropped as
		// the project's own code unless the folder is outside.
		name = p.Source
	}
	p.Name = normalizePyPI(name)
	if p.Name == "" {
		p.Name = p.Source
	}
	return p
}

// pipSource classifies an archive URL or a local path, which pip does not
// read as a git repository even when it ends in ".git".
func pipSource(ref string) (source, version string) {
	if ref = normalRef(ref); hasAnyPrefix(ref, "http://", "https://") {
		return urlSource(ref)
	}
	return sourceFor(ref)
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
	// Besides "default" and "develop" there is one section for each custom
	// category of the Pipfile ([docs]).
	for _, section := range sections {
		var deps map[string]struct {
			Version string   `json:"version"`
			Git     string   `json:"git"`
			Hg      string   `json:"hg"`
			Svn     string   `json:"svn"`
			Bzr     string   `json:"bzr"`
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
			case d.Hg+d.Svn+d.Bzr != "":
				p.Source, p.Version = gitSource(cmp.Or(d.Hg, d.Svn, d.Bzr), d.Ref)
			case d.File+d.Path != "":
				p.Source, p.Version = pipSource(cmp.Or(d.File, d.Path))
			default:
				v, ok := strings.CutPrefix(d.Version, "==")
				if !ok || v == "" {
					pkgs = append(pkgs, unreadable(p.Name, "", "no exact version", cmp.Or(d.Version, "any version")))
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
	return pkgs, nil, nil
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
	if err := decodeTOMLExact(data, &lock); err != nil {
		return nil, nil, invalid("poetry.lock", data, err)
	}
	var pkgs []Package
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
			eachPythonFile(files, func(f map[string]any) {
				name, _ := f["file"].(string)
				pkg.Digests = append(pkg.Digests, pythonDigest(f, name)...)
			})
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
			if refScheme(src.URL) != "" {
				pkg.Source, pkg.Version = pipSource(src.URL)
			}
		case "directory":
			pkg.Source, pkg.Version = "path:"+src.URL, "path:"+src.URL
		default:
			pkg = unreadable(pkg.Name, pkg.Version, unknownKind, src.Type+" "+src.URL)
		}
		pkgs = append(pkgs, pkg)
	}
	return pkgs, nil, nil
}

// unknownKind is why an entry with a kind of source of a newer format is not
// read.
const unknownKind = "a kind of source depdelta does not know"

// eachPythonFile calls f with the archives a poetry.lock or uv.lock lists
// for a package, as the TOML decoder left them: tables with a hash and a
// file name or URL.
func eachPythonFile(files any, f func(map[string]any)) {
	switch list := files.(type) {
	case map[string]any:
		f(list)
	case []map[string]any:
		for _, x := range list {
			f(x)
		}
	case []any:
		for _, x := range list {
			if x, ok := x.(map[string]any); ok {
				f(x)
			}
		}
	}
}

// pythonDigest reads the hash of an archive.
func pythonDigest(f map[string]any, file string) []Digest {
	if hash, ok := f["hash"].(string); ok {
		if d, ok := hashDigest(hash, file); ok {
			return []Digest{d}
		}
	}
	return nil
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

// uvSourceKinds are the keys of a source, in the order uv looks for them. The
// first one counts.
var uvSourceKinds = []string{"registry", "git", "url", "path", "directory", "editable", "virtual"}

// source returns the kind of the entry's source and its value.
func (p uvPackage) source() (kind, value string) {
	for _, k := range uvSourceKinds {
		if v, ok := p.Source[k]; ok {
			value, _ = v.(string)
			return k, value
		}
	}
	return "", ""
}

// local reports whether the entry is a project of the workspace itself.
func (p uvPackage) local() bool {
	kind, _ := p.source()
	return kind == "virtual" || kind == "editable"
}

func parseUv(data []byte) ([]Package, []string, error) {
	var lock struct {
		Package []uvPackage `toml:"package"`
	}
	if err := decodeTOMLExact(data, &lock); err != nil {
		return nil, nil, invalid("uv.lock", data, err)
	}
	var pkgs []Package
	var direct map[string]bool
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
		switch kind, value := p.source(); kind {
		case "registry":
			uvDownloads(&pkg, p, registries.get(value))
		case "virtual":
			continue // the project itself
		case "git":
			// https://github.com/x/y?rev=main#<commit>
			repo, commit, _ := strings.Cut(value, "#")
			pkg.Source, pkg.Version = gitSource(repo, commit)
		case "url":
			pkg.Source, pkg.Version = urlSource(value)
		case "path":
			pkg.Source, pkg.Version = "file:"+value, "file:"+value
		case "directory", "editable":
			// Workspace members are editable folders inside the
			// repository, dropped later as the project's own code.
			pkg.Source, pkg.Version = "path:"+value, "path:"+value
		default:
			pkg = unreadable(pkg.Name, pkg.Version, unknownKind, fmt.Sprint(p.Source))
		}
		pkgs = append(pkgs, pkg)
	}
	markTransitive(pkgs, direct)
	markUvDev(pkgs, lock.Package)
	return pkgs, nil, nil
}

// archiveHosts are hosts that well-known indexes serve their archives from.
var archiveHosts = map[string]string{"download.pytorch.org": "download-r2.pytorch.org"}

// uvDownloads records the index of a registry package, any other places its
// archives are, since uv downloads them from the URLs in the lockfile, and
// their hashes. A wheel of another project is not this package at all: uv
// would install it under this one's name.
func uvDownloads(pkg *Package, p uvPackage, index []string) {
	pkg.Registries = index
	owner := registryOwner(index[0])
	add := func(f map[string]any) {
		u, _ := f["url"].(string)
		rest, public := strings.CutPrefix(u, "https://files.pythonhosted.org/")
		if !public && u != "" {
			// A path is relative to an index on disk.
			u = normalRef(u)
			if refScheme(u) != "" {
				if from := registryOwner(u); from != owner && SourceHost(from) != archiveHosts[SourceHost(index[0])] && !IsLocalSource(from) {
					pkg.Registries = union(pkg.Registries, []string{from})
				}
			}
			rest = u
		}
		rest, _, _ = strings.Cut(rest, "#")
		rest, _, _ = strings.Cut(rest, "?")
		file := rest[strings.LastIndexAny(rest, `/\\`)+1:]
		if pkg.Source == "" && strings.HasSuffix(file, ".whl") && !wheelOf(file, pkg.Name) {
			pkg.Source, pkg.Version = urlSource(u)
		}
		pkg.Digests = append(pkg.Digests, pythonDigest(f, file)...)
	}
	eachPythonFile(p.Wheels, add)
	eachPythonFile(p.Sdist, add)
}

// wheelOf reports whether a wheel's file name, name-version-tags.whl, names
// the project.
func wheelOf(file, project string) bool {
	name, _, _ := strings.Cut(file, "-")
	return name == project || normalizePyPI(name) == project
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
