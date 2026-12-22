package lockfile

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"slices"
	"strings"
)

// Registries and digests. A registry package has no Source, but its lockfile
// entry may still say which registry it downloads from and what the download
// must hash to. The diff compares both, so that a package cannot start to
// come from somewhere else, or be something else, behind an unchanged
// version.

// PublicRegistry is the RegistryKey of an ecosystem's public registry.
const PublicRegistry = "public"

const (
	npmRegistryURL = "https://registry.npmjs.org"
	pypiURL        = "https://pypi.org/simple"
)

// publicRegistries are the hosts of each ecosystem's public registry,
// including the hosts it serves downloads from and mirrors that hold nothing
// but copies of it.
var publicRegistries = map[Ecosystem]map[string]bool{
	Npm:       publicNpmRegistries,
	PyPI:      {"pypi.org": true, "files.pythonhosted.org": true, "pypi.python.org": true},
	CratesIO:  {"index.crates.io": true, "static.crates.io": true, "crates.io": true},
	Packagist: packagistHosts,
	RubyGems:  rubygemsHosts,
}

// sharedHosts serve registries of many owners, so the host alone does not
// say whose registry it is. The value is which segments of the path name the
// owner: after how many, and how many.
var sharedHosts = map[string][2]int{
	"github.com": {0, 1}, "raw.githubusercontent.com": {0, 1}, "gitlab.com": {0, 1}, "bitbucket.org": {0, 1},
	"pkgs.dev.azure.com": {0, 1}, // /<organization>/...
	"npm.cloudsmith.io":  {0, 2}, // /<owner>/<repository>
	"dl.cloudsmith.io":   {1, 2}, // /public/<owner>/<repository> or /basic/...
	"npm.fury.io":        {0, 1}, "pypi.fury.io": {0, 1}, "gem.fury.io": {0, 1},
	"pypi.anaconda.org":       {0, 1},
	"codeberg.org":            {2, 1}, // /api/packages/<owner>
	"packagecloud.io":         {0, 2},
	"www.myget.org":           {1, 1}, // /F/<feed>
	"rubygems.pkg.github.com": {0, 1},
	"repo.packagist.com":      {0, 1},
	"storage.googleapis.com":  {0, 1}, // /<bucket>
	"s3.amazonaws.com":        {0, 1},
}

// sharedOwner returns where in a path the owner of a registry on host is.
func sharedOwner(host string) (at [2]int, shared bool) {
	if strings.HasSuffix(host, ".pkg.dev") {
		return [2]int{0, 1}, true // /<project>
	}
	at, shared = sharedHosts[host]
	return at, shared
}

// registryOwner cuts a URL down to what says whose registry it is on: the
// host, and on a shared host the part of the path that names the owner.
func registryOwner(u string) string {
	host := SourceHost(u)
	if host == "" {
		return registryURL(u)
	}
	at, shared := sharedOwner(host)
	if !shared {
		return "https://" + host
	}
	segs := strings.Split(SourcePath(u), "/")
	if host == "gitlab.com" && len(segs) > 3 && segs[0] == "api" {
		at = [2]int{2, 2} // /api/v4/projects/<id>
	}
	from := min(at[0], len(segs))
	return "https://" + host + "/" + strings.Join(segs[from:min(from+at[1], len(segs))], "/")
}

// RegistryKey identifies who runs a registry, for comparing two of a
// package's Registries: PublicRegistry, the host, or the whole URL on hosts
// that many owners share.
func RegistryKey(eco Ecosystem, registry string) string {
	host := SourceHost(registry)
	_, shared := sharedOwner(host)
	switch {
	case publicRegistries[eco][host], eco == CratesIO && registry == "https://github.com/rust-lang/crates.io-index":
		return PublicRegistry
	case host == "", shared:
		return registry
	}
	return host
}

// registryURL is the URL of a registry as lockfiles write it, without
// credentials. A registry can also be a folder.
func registryURL(raw string) string {
	raw = strings.TrimPrefix(strings.TrimPrefix(raw, "registry+"), "sparse+")
	raw = normalRef(raw)
	if !strings.Contains(raw, "://") {
		s, _ := sourceFor(raw)
		return escapeUnsafe(s)
	}
	return escapeUnsafe(strings.TrimRight(cleanURL(raw), "/"))
}

// registryCache remembers the Registries value of each registry a lockfile
// names, since thousands of packages share a few.
type registryCache map[string][]string

func (c registryCache) get(raw string) []string {
	r, ok := c[raw]
	if !ok {
		r = []string{registryURL(raw)}
		c[raw] = r
	}
	return r
}

// Digest is one hash a lockfile expects of a package's archive.
type Digest struct {
	// Algo is the algorithm ("sha512"), or another name for values that only
	// compare among themselves: "git" for the commit of a Composer release,
	// "yarn:10c0" for the archives a Yarn 2+ version builds, "nuget" for
	// NuGet's content hash.
	Algo string
	// Value is hex or base64, as written.
	Value string
	// File names the archive, for packages with several (wheels), when the
	// lockfile says.
	File string
}

// parseSRI reads an npm integrity string: "sha512-<base64>", or several
// separated by spaces.
func parseSRI(s string) []Digest {
	if s == "" {
		return nil
	}
	out := make([]Digest, 0, 1)
	for f := range strings.FieldsSeq(s) {
		if algo, value, ok := strings.Cut(f, "-"); ok {
			value, _, _ = strings.Cut(value, "?")
			out = append(out, Digest{Algo: algo, Value: value})
		}
	}
	return out
}

// hashDigest reads "sha256:<hex>".
func hashDigest(s, file string) (Digest, bool) {
	algo, value, ok := strings.Cut(s, ":")
	return Digest{Algo: strings.ToLower(algo), Value: value, File: file}, ok && algo != "" && value != ""
}

// digestRank orders algorithms by strength; package managers trust the
// strongest one a lockfile has.
var digestRank = map[string]int{"md5": 1, "sha1": 2, "sha224": 3, "sha256": 4, "sha384": 5, "sha512": 6}

// DigestMatch is the result of comparing the digests of one version.
type DigestMatch int

const (
	// DigestUnknown: the lockfiles have no digests that can be compared, for
	// example none at all, sha1 before and sha512 after, or hashes of
	// different files.
	DigestUnknown DigestMatch = iota
	DigestSame
	DigestDiffers
)

// CompareDigests compares what two lockfiles expect of the same version,
// using the strongest algorithm both have.
func CompareDigests(eco Ecosystem, before, after []Digest) DigestMatch {
	if len(before) == 0 || len(after) == 0 {
		return DigestUnknown
	}
	if slices.Equal(before, after) {
		return DigestSame
	}
	algo, found := "", false
	for _, a := range after {
		if (!found || digestRank[a.Algo] > digestRank[algo]) && a.Algo != algo &&
			slices.ContainsFunc(before, func(b Digest) bool { return b.Algo == a.Algo }) {
			algo, found = a.Algo, true
		}
	}
	if !found {
		return DigestUnknown
	}
	byFile, shared, all := true, false, true
	for _, b := range before {
		byFile = byFile && (b.Algo != algo || b.File != "")
	}
	for _, a := range after {
		byFile = byFile && (a.Algo != algo || a.File != "")
	}
	result := DigestUnknown
	for _, a := range after {
		if a.Algo != algo {
			continue
		}
		sameFile, equal := false, false
		for _, b := range before {
			if b.Algo != algo || (byFile && b.File != a.File) {
				continue
			}
			sameFile = true
			if sameDigest(a.Value, b.Value) {
				equal = true
				break
			}
		}
		if byFile && sameFile {
			if !equal {
				return DigestDiffers
			}
			result = DigestSame
		}
		shared, all = shared || equal, all && equal
	}
	switch {
	case byFile:
		return result // wheels come and go; only the same file must stay the same
	case eco == PyPI && shared, all:
		// A list of hashes without file names grows when a release gets more
		// wheels. Elsewhere a version is one archive with one hash.
		return DigestSame
	}
	return DigestDiffers
}

// sameDigest compares two values, each in hex or base64.
func sameDigest(a, b string) bool {
	return a == b || digestBytes(a) == digestBytes(b)
}

func digestBytes(s string) string {
	switch len(s) {
	case 32, 40, 56, 64, 96, 128: // the lengths of hashes in hex
		if raw, err := hex.DecodeString(s); err == nil {
			return string(raw)
		}
	}
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil {
		return string(raw)
	}
	return s
}

// union appends the values of b that a does not have.
func union[T comparable](a, b []T) []T {
	if len(a) == 0 {
		return b
	}
	for _, x := range b {
		if !slices.Contains(a, x) {
			a = append(slices.Clip(a), x) // a may be shared: never write into it
		}
	}
	return a
}

// npmPublic holds the Registries values of public npm hosts.
var npmPublic = map[string][]string{}

func init() {
	for h := range publicNpmRegistries {
		npmPublic[h] = []string{"https://" + h}
	}
}

// npmRegistries is the Registries value for a registry base URL.
func npmRegistries(base string) []string {
	if base == "" {
		return nil
	}
	if host, ok := strings.CutPrefix(base, "https://"); ok && npmPublic[host] != nil {
		return npmPublic[host]
	}
	return []string{base}
}

// npmTarballSuffixes are the ways registries lay out the tarball of a
// package below their base URL.
//
//	/<name>/-/<unscoped name>-<version>.tgz         npm, Verdaccio, Nexus
//	/@scope/name/-/@scope/name-<version>.tgz        Artifactory, GitLab
//	/<name>/download/<either file name>.tgz         npmmirror and cnpm
func npmTarballBase(pu *url.URL, p, name, version string) (string, bool) {
	unscoped := name[strings.LastIndex(name, "/")+1:]
	for _, dir := range []string{"/-/", "/download/"} {
		for _, file := range []string{unscoped, name} {
			if prefix, ok := strings.CutSuffix(p, "/"+name+dir+file+"-"+version+".tgz"); ok {
				return escapeUnsafe(pu.Scheme + "://" + strings.ToLower(pu.Host) + prefix), true
			}
		}
	}
	return "", false
}

// publicNpmTarball is a quick check for the URL most entries have: exactly
// this package and version on npmjs.org or yarnpkg.com.
func publicNpmTarball(u, name, version string) (base string, ok bool) {
	for _, b := range []string{npmRegistryURL, "https://registry.yarnpkg.com"} {
		rest, ok := strings.CutPrefix(u, b)
		if !ok {
			continue
		}
		rest, _, _ = strings.Cut(rest, "#")
		rest, ok = strings.CutPrefix(rest, "/")
		if ok {
			rest, ok = strings.CutPrefix(rest, name)
		}
		if ok {
			rest, ok = strings.CutPrefix(rest, "/-/")
		}
		if ok {
			rest, ok = strings.CutPrefix(rest, name[strings.LastIndex(name, "/")+1:])
		}
		if ok {
			rest, ok = strings.CutPrefix(rest, "-")
		}
		if ok {
			rest, ok = strings.CutSuffix(rest, ".tgz")
		}
		if ok && rest == version {
			return b, true
		}
	}
	return "", false
}
