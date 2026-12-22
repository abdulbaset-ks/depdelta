package lockfile

import (
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Non-registry sources. A package that does not come from its ecosystem's
// registry gets a Source that says where it does come from:
//
//	git+https://github.com/acme/tool.git#<commit>   a git repository
//	https://example.com/tool-1.0.0.tgz               a download URL
//	file:vendor/tool-1.0.0.tgz                       an archive on disk
//	path:../tool                                     a directory on disk
//
// Its Version is the commit, or else the location itself, so that moving
// to another commit or URL is a change like any version bump.

// gitSource describes a git dependency. ref is the commit, or a branch or
// tag when the lockfile records no commit. The version is the commit; a
// branch or tag could read like a registry version ("1.0.0"), so without a
// commit the version is the whole source.
func gitSource(repo, ref string) (source, version string) {
	repo = strings.TrimPrefix(cleanURL(gitURL(normalRef(repo))), "git+")
	source = "git+" + repo
	if ref != "" {
		source += "#" + ref
	}
	if commitRE.MatchString(ref) {
		return source, ref
	}
	return source, source
}

var commitRE = regexp.MustCompile(`^[0-9a-f]{7,64}$`)

// urlSource describes a download URL. A GitHub archive URL is a git
// dependency in disguise, and is reported as one so that an allow entry
// for the repository covers it.
func urlSource(u string) (source, version string) {
	u = normalRef(u)
	if repo, ref, ok := githubArchive(u); ok {
		return gitSource(repo, ref)
	}
	u, _, _ = strings.Cut(u, "#") // Yarn appends the archive's hash
	source = cleanURL(u)
	return source, source
}

// normalRef writes a URL the way package managers understand it. They parse
// it with a standard URL parser, which drops line breaks and tabs, ignores
// the case of the scheme, and for http and https takes any number of slashes
// and backslashes in front of the host: "HTTPS:\\host/x", "https:host/x" and
// "https:///host/x" are all https://host/x. Text without a scheme only loses
// the spaces around it.
func normalRef(ref string) string {
	if plainRef(ref) {
		return ref
	}
	ref = urlSkipped.Replace(ref)
	ref = strings.TrimFunc(ref, func(r rune) bool { return r <= ' ' })
	scheme := refScheme(ref)
	if scheme == "" {
		return ref
	}
	rest := ref[len(scheme)+1:]
	switch scheme[strings.LastIndex(scheme, "+")+1:] { // "git+https"
	case "http", "https":
		end := strings.IndexAny(rest, "?#")
		if end < 0 {
			end = len(rest)
		}
		rest = "//" + strings.TrimLeft(strings.ReplaceAll(rest[:end], `\`, "/"), "/") + rest[end:]
	}
	return scheme + ":" + rest
}

// plainRef quickly recognizes text that normalRef would leave as it is: a
// well-formed https URL, or anything that is no URL.
func plainRef(ref string) bool {
	rest, url := strings.CutPrefix(ref, "https://")
	if url && (rest == "" || rest[0] == '/') {
		return false
	}
	for i := range len(rest) {
		if c := rest[i]; c <= ' ' || c == '\\' && url || c == ':' && !url {
			return false
		}
	}
	return true
}

// urlSkipped are the characters URL parsers drop wherever they are.
var urlSkipped = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// refScheme returns the scheme of a reference in lower case, or "" when it
// has none. A single letter is a Windows drive.
func refScheme(ref string) string {
	i := strings.IndexByte(ref, ':')
	if i < 2 || !validScheme(ref[:i]) || !isLetter(ref[0]) {
		return ""
	}
	return strings.ToLower(ref[:i])
}

func isLetter(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' }

// otherSource describes a reference with a scheme depdelta does not know. It
// leads out of the repository for all depdelta can tell.
func otherSource(ref string) (source, version string) {
	source = cleanURL(ref)
	if strings.HasSuffix(source, unparsableURL) {
		// No host to be found: show what cannot be a secret.
		scheme := refScheme(ref)
		rest := ref[len(scheme)+1:]
		if i := strings.IndexAny(rest, "?#"); i >= 0 {
			rest = rest[:i]
		}
		if at := strings.LastIndex(rest, "@"); at > 0 && strings.Contains(rest[:at], ":") {
			rest = rest[at+1:]
		}
		source = scheme + ":" + rest
	}
	return source, source
}

// Unreadable marks the Source of an entry that depdelta cannot make sense of:
// "unreadable:" and why. The entry takes part in the comparison like any
// other, so one that is new or different is reported, and one that was there
// before is not.
const Unreadable = "unreadable:"

// unreadable makes a package of an entry that could not be read. detail, as
// written in the lockfile, tells apart entries that differ.
func unreadable(name, version, why, detail string) Package {
	name, version, detail = strings.TrimSpace(name), strings.TrimSpace(version), strings.TrimSpace(detail)
	if refScheme(detail) != "" {
		_, detail = otherSource(normalRef(detail))
	}
	switch {
	case version == "" && detail == "":
		version = "unknown version"
	case version == "":
		version = detail
	case detail != "" && detail != version:
		version += " (" + detail + ")"
	}
	if name == "" {
		name = "unnamed entry"
	}
	return Package{Name: name, Version: version, Source: Unreadable + why}
}

// localSource describes a file or directory on disk, relative to the
// lockfile. Archives (.tgz, .zip, .whl, ...) are files; anything else is
// taken to be a directory, which may be the project's own code.
func localSource(p string) (source, version string) {
	p = strings.TrimPrefix(p, "file://")
	p = strings.TrimPrefix(p, "file:")
	if isArchive(p) {
		source = "file:" + p
	} else {
		source = "path:" + p
	}
	return source, source
}

// sourceFor classifies a reference that is not a registry version: a git
// URL or shorthand, a download URL, or a local path.
func sourceFor(ref string) (source, version string) {
	ref = normalRef(ref)
	switch {
	case isGitRef(ref):
		repo, commit, _ := strings.Cut(ref, "#")
		// Yarn Berry writes #commit=<sha>, possibly after other keys.
		for _, kv := range strings.Split(commit, "&") {
			if sha, ok := strings.CutPrefix(kv, "commit="); ok {
				commit = sha
			}
		}
		return gitSource(repo, commit)
	case strings.HasPrefix(ref, "http://"), strings.HasPrefix(ref, "https://"):
		return urlSource(ref)
	}
	switch refScheme(ref) {
	case "", "file":
		return localSource(ref)
	case "link", "portal", "workspace":
		_, dir, _ := strings.Cut(ref, ":")
		return "path:" + dir, "path:" + dir // always a folder
	}
	return otherSource(ref)
}

// scpRE matches an scp-like address, user@host:path.
var scpRE = regexp.MustCompile(`^[\w.-]+@[\w.-]+:`)

// isGitRef reports whether ref names a git repository: a git URL, a
// hosting shorthand (github:user/repo) or an scp-like address.
func isGitRef(ref string) bool {
	return hasAnyPrefix(ref, "git+", "git://", "github:", "gitlab:", "bitbucket:", "gist:") ||
		(strings.HasPrefix(ref, "http") && (strings.Contains(ref, ".git#") || strings.HasSuffix(ref, ".git"))) ||
		strings.HasPrefix(ref, "ssh://") || scpRE.MatchString(ref)
}

// gitURL turns hosting shorthands and scp-like addresses into URLs.
func gitURL(repo string) string {
	for prefix, host := range map[string]string{"github:": "github.com", "gitlab:": "gitlab.com", "bitbucket:": "bitbucket.org", "gist:": "gist.github.com"} {
		if rest, ok := strings.CutPrefix(repo, prefix); ok {
			return "https://" + host + "/" + rest
		}
	}
	// git@github.com:user/repo.git
	if !strings.Contains(repo, "://") {
		if at, colon := strings.Index(repo, "@"), strings.Index(repo, ":"); at >= 0 && colon > at {
			return "ssh://" + repo[:colon] + "/" + repo[colon+1:]
		}
	}
	return repo
}

var githubArchiveRE = regexp.MustCompile(`^https://(?:codeload\.github\.com/([^/]+)/([^/]+)/(?:tar\.gz|zip|legacy\.tar\.gz)/([^/?#]+)|github\.com/([^/]+)/([^/]+)/archive/([^/?#]+?)(?:\.tar\.gz|\.zip))$`)

// githubArchive recognizes GitHub's archive downloads of a commit, which
// pnpm and Yarn write for github: dependencies.
func githubArchive(u string) (repo, ref string, ok bool) {
	u, _, _ = strings.Cut(u, "#")
	m := githubArchiveRE.FindStringSubmatch(u)
	switch {
	case m == nil:
		return "", "", false
	case m[1] != "":
		return "https://github.com/" + m[1] + "/" + m[2], m[3], true
	}
	return "https://github.com/" + m[4] + "/" + m[5], m[6], true
}

func isArchive(p string) bool {
	p = strings.ToLower(p)
	for _, ext := range []string{".tgz", ".tar.gz", ".tar", ".tar.bz2", ".tar.xz", ".zip", ".whl", ".gem", ".crate", ".nupkg", ".jar"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

// secretParam matches query parameter names that may carry credentials.
var secretParam = regexp.MustCompile(`(?i)token|key|secret|pass|auth|sig|credential|session`)

// cleanURL removes credentials from a URL: a user name and password, and
// query parameters that look like tokens. Lockfiles sometimes hold them,
// and reports are posted where more people can read them.
func cleanURL(raw string) string {
	prefix := ""
	if rest, ok := strings.CutPrefix(raw, "git+"); ok {
		prefix, raw = "git+", rest
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return prefix + redactURL(raw)
	}
	u.User = nil
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			if secretParam.MatchString(k) {
				q.Del(k)
			}
		}
		u.RawQuery = q.Encode()
	}
	return prefix + u.String()
}

// unparsableURL stands in for a URL that cannot be cleaned safely.
const unparsableURL = "<unparsable URL>"

// redactURL cleans a URL that url.Parse rejects, by hand: it drops the
// user name and password, the query and the fragment. When it cannot tell
// where the host is, it returns a placeholder rather than risk showing a
// secret.
func redactURL(raw string) string {
	scheme, host, rest, ok := splitURL(raw)
	if ok && !strings.Contains(raw[:len(raw)-len(rest)], "@") {
		// Without a user name, "host:x" with x not a port may be
		// "user:password" cut short at a "#" or "/" in the password.
		if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host[:i], "]") && strings.Trim(host[i+1:], "0123456789") != "" {
			ok = false
		}
	}
	if !ok {
		if i := strings.Index(raw, "://"); i > 0 && validScheme(raw[:i]) {
			return raw[:i] + "://" + unparsableURL
		}
		return unparsableURL
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	return scheme + "://" + host + rest
}

// splitURL finds the scheme, the host (with any port) and the rest of a
// URL without url.Parse, dropping a user name and password. ok is false
// when the host cannot be told apart from a password, as when an "@"
// follows a "/", "?" or "#".
func splitURL(raw string) (scheme, host, rest string, ok bool) {
	i := strings.Index(raw, "://")
	if i <= 0 || !validScheme(raw[:i]) {
		return "", "", "", false
	}
	scheme, after := raw[:i], raw[i+3:]
	end := strings.IndexAny(after, "/?#")
	if end < 0 {
		end = len(after)
	}
	if strings.Contains(after[end:], "@") && !strings.Contains(after[:end], "@") {
		// "user:pa/ss@host" or "host/@scope/x": no way to know.
		return "", "", "", false
	}
	authority := after[:end]
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	if hostName(authority) == "" {
		return "", "", "", false
	}
	return scheme, authority, after[end:], true
}

// hostName returns the lower-case host of an authority ("host:port",
// "[::1]:80"), or "" when it holds characters no host name has.
func hostName(authority string) string {
	h := authority
	if strings.HasPrefix(h, "[") {
		end := strings.Index(h, "]")
		if end < 0 {
			return ""
		}
		h = h[1:end]
		if strings.Trim(h, "0123456789abcdefABCDEF:.") != "" {
			return ""
		}
		return strings.ToLower(h)
	}
	h, _, _ = strings.Cut(h, ":")
	if h == "" || strings.Trim(strings.ToLower(h), "abcdefghijklmnopqrstuvwxyz0123456789.-_") != "" {
		return ""
	}
	return strings.ToLower(h)
}

func validScheme(s string) bool {
	return s != "" && strings.Trim(strings.ToLower(s), "abcdefghijklmnopqrstuvwxyz0123456789+-.") == ""
}

// SourceHost returns the host a non-registry source downloads from, or ""
// for a local file or directory.
func SourceHost(source string) string {
	if source == "" || hasAnyPrefix(source, "file:", "path:", Unreadable) {
		return ""
	}
	raw := strings.TrimPrefix(source, "git+")
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return strings.ToLower(u.Hostname())
	}
	// A URL url.Parse rejects can still name its host.
	if _, host, _, ok := splitURL(raw); ok {
		return hostName(host)
	}
	return ""
}

// SourcePath returns the path of a non-registry source within its host,
// without a ".git" suffix: "acme/tool" for git+https://github.com/acme/tool.git.
// For a local source it is the path on disk.
func SourcePath(source string) string {
	for _, prefix := range []string{"file:", "path:"} {
		if p, ok := strings.CutPrefix(source, prefix); ok {
			return p
		}
	}
	u, err := url.Parse(strings.TrimPrefix(source, "git+"))
	if err != nil {
		return ""
	}
	// Clean, so "acme/../other" cannot pass for a path under acme.
	return strings.TrimSuffix(strings.Trim(path.Clean("/"+u.Path), "/"), ".git")
}

// SourceSegments splits the path of a source into its segments, for
// matching against allow entries: "acme", "tool" for
// git+https://github.com/acme/tool.git, and "vendor", "x.tgz" for
// file:vendor/x.tgz. An absolute local path starts with an empty segment.
// ok is false when the path could point somewhere other than it reads:
// "." or ".." segments (other than leading ".." in a local path), or an
// encoded "/" or "\" (%2F, %5C) that a server may decode later.
func SourceSegments(source string) (segs []string, ok bool) {
	for _, prefix := range []string{"file:", "path:"} {
		if p, found := strings.CutPrefix(source, prefix); found {
			return LocalSegments(p)
		}
	}
	u, err := url.Parse(strings.TrimPrefix(source, "git+"))
	if err != nil || u.Host == "" {
		return nil, false
	}
	for _, s := range strings.Split(u.EscapedPath(), "/") {
		if s == "" {
			continue
		}
		d, err := url.PathUnescape(s)
		if err != nil || d == "." || d == ".." || strings.ContainsAny(d, `/\`) {
			return nil, false
		}
		segs = append(segs, d)
	}
	if n := len(segs); n > 0 {
		segs[n-1] = strings.TrimSuffix(segs[n-1], ".git")
		if segs[n-1] == "" {
			segs = segs[:n-1]
		}
	}
	return segs, true
}

// LocalSegments splits a path on disk into its segments, with "/" or "\"
// as separators. An absolute path (/x, C:/x, \\server\share) starts with
// an empty segment, so it never lines up with a relative one. A leading
// "./" is dropped. ok is false for "." or ".." segments after the start,
// which could lead out of the folder the path seems to be in.
func LocalSegments(p string) (segs []string, ok bool) {
	p = strings.ReplaceAll(p, `\`, "/")
	abs := strings.HasPrefix(p, "/") || (len(p) > 1 && p[1] == ':')
	if abs {
		segs = append(segs, "")
	}
	leading := !abs
	for _, s := range strings.Split(p, "/") {
		switch {
		case s == "", s == "." && leading:
			continue
		case s == ".." && leading:
		case s == "." || s == "..":
			return nil, false
		default:
			leading = false
		}
		segs = append(segs, s)
	}
	return segs, true
}

// IsLocalSource reports whether a source is a file or directory on disk.
func IsLocalSource(source string) bool {
	return strings.HasPrefix(source, "file:") || strings.HasPrefix(source, "path:")
}

// insideRepo reports whether dir, a directory path written in the lockfile
// at lockPath, stays inside the repository. lockPath is relative to the
// repository root when depdelta reads it from git; for any other path only
// directories under the lockfile's own folder count as inside.
func insideRepo(lockPath, dir string) bool {
	dir = strings.ReplaceAll(dir, `\`, "/")
	if dir == "" || path.IsAbs(dir) || strings.HasPrefix(dir, "~") || (len(dir) > 1 && dir[1] == ':') {
		return false
	}
	lockPath = strings.ReplaceAll(lockPath, `\`, "/")
	base := path.Dir(lockPath)
	if path.IsAbs(lockPath) || (len(lockPath) > 1 && lockPath[1] == ':') || strings.HasPrefix(path.Clean(lockPath), "../") {
		base = "."
	}
	p := path.Clean(path.Join(base, dir))
	return p != ".." && !strings.HasPrefix(p, "../")
}

// dropOwnCode removes directory dependencies inside the repository, such as
// workspace members and local packages: they are the project's own code,
// reviewed in the same change, not third-party sources.
func dropOwnCode(lockPath string, pkgs []Package) []Package {
	kept := pkgs[:0]
	for _, p := range pkgs {
		if dir, ok := strings.CutPrefix(p.Source, "path:"); ok && insideRepo(lockPath, dir) {
			continue
		}
		kept = append(kept, p)
	}
	return kept
}

// escapeUnsafe writes control and invisible characters as \u escapes, for
// sources that must stay visible rather than be dropped.
func escapeUnsafe(s string) string {
	if !unsafeText(s) {
		return s
	}
	q := strconv.QuoteToASCII(s)
	return q[1 : len(q)-1]
}

// nonRegistrySpec reports whether a dependency range in a package manifest
// asks for something other than a registry version: a git repository, a
// URL, a local path or a GitHub shorthand (user/repo).
func nonRegistrySpec(spec string) bool {
	spec = strings.TrimSpace(spec)
	if strings.Contains(spec, "://") || isGitRef(spec) {
		return true
	}
	switch refScheme(spec) {
	case "":
	case "npm", "workspace", "catalog", "jsr", "patch":
		return false // what they stand for is in the lockfile
	default:
		return true
	}
	// user/repo, user/repo#ref: no spaces, no version operators, one slash.
	if i := strings.Index(spec, "/"); i > 0 && !strings.HasPrefix(spec, "@") && !strings.ContainsAny(spec, " <>=^~|*") && !strings.Contains(spec[i+1:], "/") {
		return true
	}
	return false
}

// publicNpmRegistries are hosts that serve only registry packages.
var publicNpmRegistries = map[string]bool{"registry.npmjs.org": true, "registry.yarnpkg.com": true, "registry.npmmirror.com": true}

// npmRegistryTarball reports whether u is the registry tarball of name at
// version (see npmTarballBase), and the base URL of that registry. A URL on
// a public registry must name exactly this package; another host (a company
// registry or mirror) passes when the URL has the registry layout and no
// manifest asked for a URL. Whether the project should trust that host is
// for the diff to judge, by its RegistryKey.
func npmRegistryTarball(u, name, version string) (base string, ok bool) {
	u, _, _ = strings.Cut(u, "#")
	pu, err := url.Parse(u)
	if err != nil || (pu.Scheme != "https" && pu.Scheme != "http") || pu.Host == "" {
		return "", false
	}
	p, err := url.PathUnescape(pu.EscapedPath())
	if err != nil {
		return "", false
	}
	if strings.EqualFold(pu.Hostname(), "npm.pkg.github.com") {
		// GitHub Packages: /download/<name>/<version>/<hash>
		return "https://npm.pkg.github.com", strings.HasPrefix(p, "/download/"+name+"/"+version+"/")
	}
	return npmTarballBase(pu, p, name, version)
}

// npmPublicHost reports whether u is on a public npm registry.
func npmPublicHost(u string) bool {
	pu, err := url.Parse(u)
	return err == nil && publicNpmRegistries[strings.ToLower(pu.Hostname())]
}

// npmResolved classifies where an npm, Yarn, pnpm or Bun entry was
// downloaded from. specAsked is true when some manifest asked for this
// package by URL, git or path. For a registry package the source is empty
// and registry is the registry's base URL, or empty when not recorded.
func npmResolved(name, version, resolved string, specAsked bool) (source, ver, registry string) {
	if resolved == "" {
		return "", version, ""
	}
	if base, ok := publicNpmTarball(resolved, name, version); ok {
		return "", version, base
	}
	resolved = normalRef(resolved)
	if hasAnyPrefix(resolved, "http://", "https://") && !isGitRef(resolved) {
		if base, ok := npmRegistryTarball(resolved, name, version); ok && (npmPublicHost(resolved) || !specAsked) {
			return "", version, base
		}
	}
	source, ver = npmRef(resolved)
	return source, ver, ""
}

// githubShorthand matches user/repo, which npm reads as a GitHub repository.
var githubShorthand = regexp.MustCompile(`^[\w-][\w.-]*/[\w.-]+(?:#.*)?$`)

// npmRef classifies what npm wrote for a package instead of a version. Paths
// carry "file:"; without it "user/repo" is a repository on GitHub, and Yarn 1
// writes the name of an archive in its offline mirror. Anything else would
// make npm look for some other version, tag or package.
func npmRef(ref string) (source, version string) {
	ref = normalRef(ref)
	if refScheme(ref) != "" || isGitRef(ref) {
		return sourceFor(ref)
	}
	plain, commit, _ := strings.Cut(ref, "#")
	switch {
	case isArchive(plain):
		return localSource(plain)
	case githubShorthand.MatchString(ref):
		return gitSource("github:"+plain, commit)
	}
	p := unreadable("", "", "neither a version nor a source depdelta knows", ref)
	return p.Source, p.Version
}
