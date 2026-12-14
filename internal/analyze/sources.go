package analyze

import (
	"fmt"
	"path"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// SourcePolicy lists the non-registry sources a project trusts, such as its
// own organization on a git host. A change whose sources are all allowed is
// still listed, but not flagged non-registry.
type SourcePolicy struct {
	Allow []SourcePattern
}

// SourcePattern is one allow entry: a host with an optional path prefix
// ("github.com/acme", "*.internal.example"), or a local prefix
// ("file:vendor/", "path:../shared").
type SourcePattern struct {
	// Local is "file" or "path" for a local prefix, empty for a host.
	Local string
	// Host is lower case; "*.example.com" matches every subdomain.
	Host string
	// Path holds the path segments the source's path must start with.
	Path []string
	// Text is the entry as written, for messages.
	Text string
}

// ParseSourcePattern reads one allow entry. A scheme is accepted and
// ignored ("https://github.com/acme"); a trailing "/*" means the same as
// none, since a path always matches whatever is below it.
func ParseSourcePattern(s string) (SourcePattern, error) {
	p := SourcePattern{Text: s}
	s = strings.TrimSpace(s)
	for _, local := range []string{"file", "path"} {
		if rest, ok := strings.CutPrefix(s, local+":"); ok {
			rest = strings.TrimSuffix(strings.TrimSuffix(rest, "*"), "/")
			if rest == "" {
				return p, fmt.Errorf("source %q: give a path after the %q prefix", s, local+":")
			}
			p.Local = local
			p.Path, _ = lockfile.LocalSegments(path.Clean(strings.ReplaceAll(rest, `\`, "/")))
			return p, nil
		}
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	s = strings.TrimSuffix(strings.TrimSuffix(s, "/**"), "/*")
	s = strings.TrimSuffix(s, "/")
	host, rest, _ := strings.Cut(s, "/")
	host = strings.ToLower(host)
	switch {
	case host == "" || host == "*" || host == "*.":
		return p, fmt.Errorf("source %q: give a host, such as github.com/your-org", p.Text)
	case strings.ContainsAny(s, " #?@:\\"):
		return p, fmt.Errorf("source %q: write a host and an optional path, such as github.com/your-org", p.Text)
	case strings.Contains(strings.TrimPrefix(host, "*."), "*") || strings.Contains(rest, "*"):
		return p, fmt.Errorf("source %q: a * may only start the host (*.example.com) or end the entry (github.com/your-org/*)", p.Text)
	}
	p.Host = host
	p.Path = segments(strings.TrimSuffix(rest, ".git"))
	return p, nil
}

func segments(p string) []string {
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" && s != "." {
			out = append(out, s)
		}
	}
	return out
}

// Matches reports whether a source, as a lockfile package records it, is
// covered by the pattern. A source whose path has "." or ".." segments or
// an encoded slash never matches: it may lead somewhere other than it
// reads, outside the allowed prefix.
func (p SourcePattern) Matches(source string) bool {
	got, ok := lockfile.SourceSegments(source)
	if !ok {
		return false
	}
	if p.Local != "" {
		// An absolute path only matches an absolute pattern, and a relative
		// path a relative one.
		abs := func(s []string) bool { return len(s) > 0 && s[0] == "" }
		return strings.HasPrefix(source, p.Local+":") && abs(got) == abs(p.Path) && hasSegments(got, p.Path, false)
	}
	host := lockfile.SourceHost(source)
	if host == "" {
		return false
	}
	if sub, ok := strings.CutPrefix(p.Host, "*."); ok {
		if !strings.HasSuffix(host, "."+sub) {
			return false
		}
	} else if host != p.Host {
		return false
	}
	return hasSegments(got, p.Path, true)
}

// hasSegments reports whether got starts with the segments of want.
func hasSegments(got, want []string, foldCase bool) bool {
	if len(got) < len(want) {
		return false
	}
	for i, w := range want {
		if got[i] != w && !(foldCase && strings.EqualFold(got[i], w)) {
			return false
		}
	}
	return true
}

// Allows reports whether some entry covers the source.
func (sp SourcePolicy) Allows(source string) bool {
	for _, p := range sp.Allow {
		if p.Matches(source) {
			return true
		}
	}
	return false
}

// ApplySourcePolicy removes the non-registry flag from changes whose
// sources the policy all allows, and marks them, so reports can still say
// where they come from.
func (r *Result) ApplySourcePolicy(sp SourcePolicy) {
	if len(sp.Allow) == 0 {
		return
	}
	for fi := range r.Files {
		for ci := range r.Files[fi].Changes {
			c := &r.Files[fi].Changes[ci]
			if len(c.Sources) == 0 {
				continue
			}
			allowed := true
			for _, s := range c.Sources {
				allowed = allowed && sp.Allows(s)
			}
			if !allowed {
				continue
			}
			c.SourcesAllowed = true
			var flags []Flag
			for _, f := range c.Flags {
				if f != FlagNonRegistry {
					flags = append(flags, f)
				}
			}
			c.Flags = flags
		}
	}
}
