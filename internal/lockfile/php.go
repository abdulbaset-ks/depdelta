package lockfile

import (
	"regexp"
	"slices"
	"strings"
)

// ---- composer.lock (PHP) ----

type composerPkg struct {
	Name    string        `json:"name"`
	Version string        `json:"version"`
	Type    string        `json:"type"`
	License []string      `json:"license"`
	Source  *composerFrom `json:"source"`
	Dist    *composerFrom `json:"dist"`
	// NotificationURL is where Composer reports installs. Only packages of
	// Composer repositories (Packagist, Private Packagist, Satis) have it.
	NotificationURL string `json:"notification-url"`
}

// composerFrom is where a package's repository or archive is.
type composerFrom struct {
	Type      string `json:"type"`
	URL       string `json:"url"`
	Reference string `json:"reference"`
	// Mirrors are tried before the URL when preferred, and after it if not.
	Mirrors []struct {
		URL string `json:"url"`
	} `json:"mirrors"`
}

func parseComposer(data []byte) ([]Package, []string, error) {
	var lock struct {
		Packages    []composerPkg `json:"packages"`
		PackagesDev []composerPkg `json:"packages-dev"`
	}
	if err := unmarshalExact(data, &lock); err != nil {
		return nil, nil, invalid("composer.lock JSON", data, err)
	}
	// Composer has written notification-url since 2012; a lockfile without
	// it anywhere is hand-written or very old.
	recordsNotify := false
	for _, p := range append(append([]composerPkg{}, lock.Packages...), lock.PackagesDev...) {
		recordsNotify = recordsNotify || p.NotificationURL != ""
	}
	registries := registryCache{}
	var pkgs []Package
	add := func(list []composerPkg, dev bool) {
		for _, p := range list {
			pkg := Package{
				Name:    p.Name,
				Version: p.Version,
				// Several licenses in composer.json mean the user may pick one.
				License: strings.Join(p.License, " OR "),
				Dev:     dev,
				// A Composer plugin runs its own code inside every
				// composer install and update.
				InstallScript: p.Type == "composer-plugin",
			}
			release := composerRelease(p)
			if !release || !composerRegistry(p, recordsNotify) {
				source, version, ok := composerSource(p)
				switch {
				case ok:
					pkg.Source, pkg.Version = source, version
				case p.Type == "metapackage":
					continue // only a list of requirements: nothing is installed
				case !release:
					pkg = unreadable(p.Name, p.Version, "neither a tagged release nor a source", "")
				}
			}
			if pkg.Source == "" {
				pkg.Registries, pkg.Digests = composerDownloads(p, registries)
				for _, u := range []string{distURL(p), sourceURL(p)} {
					if repo := repository(u); repo != "" {
						pkg.Repositories = union(pkg.Repositories, []string{repo})
					}
				}
			}
			pkgs = append(pkgs, pkg)
		}
	}
	add(lock.Packages, false)
	add(lock.PackagesDev, true)
	return pkgs, nil, nil
}

// composerDownloads lists the hosts a release downloads from, as an archive
// (dist) or a repository (source), and the commits they are at. Packagist
// records no hash of the archive, but its URL names the commit. A URL that
// does not is compared itself.
func composerDownloads(p composerPkg, cache registryCache) (registries []string, digests []Digest) {
	add := func(u, ref string) {
		host := SourceHost(gitURL(u))
		if host == "" {
			return
		}
		registries = union(registries, cache.get("https://"+host))
		if ref != "" {
			digests = union(digests, []Digest{{Algo: "git", Value: ref}})
		}
	}
	if u := distURL(p); u != "" {
		ref := p.Dist.Reference
		if ref == "" || !strings.Contains(u, ref) {
			ref = cleanURL(u)
		}
		add(u, ref)
	}
	if u := sourceURL(p); u != "" {
		add(u, p.Source.Reference)
	}
	for _, from := range []*composerFrom{p.Dist, p.Source} {
		if from != nil {
			for _, m := range from.Mirrors {
				add(m.URL, "")
			}
		}
	}
	return registries, digests
}

// composerRelease reports whether p is a tagged release, which advisories can
// name, rather than a branch ("dev-main", "2.x-dev") or a local path.
func composerRelease(p composerPkg) bool {
	if p.Dist != nil && p.Dist.Type == "path" {
		return false
	}
	v := strings.ToLower(p.Version)
	return looksLikeVersion(v) && !strings.HasSuffix(v, "-dev")
}

// composerRegistry reports whether a tagged release comes from a Composer
// repository such as Packagist, rather than from a vcs, package or artifact
// repository the project added (a fork at a tag, say). Composer writes a
// notification-url only for packages of Composer repositories. In a
// lockfile that never records one, a package counts as from Packagist
// unless it downloads from a host Packagist packages do not use.
func composerRegistry(p composerPkg, recordsNotify bool) bool {
	if p.NotificationURL != "" {
		return true
	}
	if recordsNotify {
		return false
	}
	for _, u := range []string{distURL(p), sourceURL(p)} {
		if u != "" && !packagistHosts[SourceHost(gitURL(u))] {
			return false
		}
	}
	return true
}

// packagistHosts are the hosts Packagist packages download from.
var packagistHosts = map[string]bool{
	"api.github.com": true, "github.com": true, "codeload.github.com": true,
	"gitlab.com": true, "bitbucket.org": true, "api.bitbucket.org": true,
	"codeberg.org": true, "packagist.org": true, "repo.packagist.org": true,
}

// composerVariable matches what Composer fills in, such as %prettyversion%.
var composerVariable = regexp.MustCompile(`%[a-z]+%`)

// repository names the repository that a git URL or an archive URL of a public
// code host leads to, as https://host/owner/name in lower case. It returns ""
// for other hosts, such as mirrors with a layout of their own.
func repository(u string) string {
	if strings.Contains(u, "%") {
		u = composerVariable.ReplaceAllString(u, "x")
	}
	u = strings.ToLower(gitURL(normalRef(u)))
	host := SourceHost(u)
	if !packagistHosts[host] || strings.HasSuffix(host, "packagist.org") {
		return ""
	}
	segs, ok := SourceSegments(u)
	switch {
	case !ok:
		// GitLab writes owner%2fname, and nothing else needs an encoded slash.
		rest, found := strings.CutPrefix(u, "https://gitlab.com/api/v4/projects/")
		id, _, _ := strings.Cut(rest, "/")
		if !found || id == "" || strings.Contains(id, ".") {
			return strings.TrimSuffix(cleanURL(u), "/")
		}
		segs = strings.Split(strings.ReplaceAll(id, "%2f", "/"), "/")
	case host == "api.github.com" && len(segs) > 2 && segs[0] == "repos":
		segs, host = segs[1:], "github.com"
	case host == "api.bitbucket.org" && len(segs) > 3 && segs[1] == "repositories":
		segs, host = segs[2:], "bitbucket.org" // /2.0/repositories/owner/name
	case host == "codeberg.org" && len(segs) > 4 && segs[0] == "api":
		segs = segs[3:] // /api/v1/repos/owner/name
	}
	host = strings.TrimPrefix(host, "codeload.")
	if host == "gitlab.com" {
		// The repository can be in a group of a group; "/-/" ends its path.
		if i := slices.Index(segs, "-"); i >= 0 {
			segs = segs[:i]
		}
	} else if len(segs) > 2 {
		segs = segs[:2]
	}
	return "https://" + host + "/" + strings.Join(segs, "/")
}

func distURL(p composerPkg) string {
	if p.Dist == nil {
		return ""
	}
	return p.Dist.URL
}

func sourceURL(p composerPkg) string {
	if p.Source == nil {
		return ""
	}
	return p.Source.URL
}

// composerSource describes where a branch, path or non-Packagist package
// comes from: a path repository, a VCS checkout at a commit, or a download.
func composerSource(p composerPkg) (source, version string, ok bool) {
	switch {
	case p.Dist != nil && p.Dist.Type == "path":
		return "path:" + p.Dist.URL, "path:" + p.Dist.URL, p.Dist.URL != ""
	case p.Source != nil && p.Source.URL != "" && (p.Source.Type == "git" || p.Source.Type == "hg" || p.Source.Type == "svn"):
		source, version = gitSource(p.Source.URL, p.Source.Reference)
		return source, version, true
	case p.Dist != nil && p.Dist.URL != "":
		source, version = urlSource(p.Dist.URL)
		if ref := p.Dist.Reference; commitRE.MatchString(ref) && !strings.Contains(source, ref) {
			source += "#" + ref
			version = ref
		}
		return source, version, true
	}
	return "", "", false
}
