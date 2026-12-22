// Package diff computes the package-level difference between two lockfiles.
package diff

import (
	"maps"
	"slices"
	"sort"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// Kind classifies a change.
type Kind string

const (
	Added      Kind = "added"
	Removed    Kind = "removed"
	Upgraded   Kind = "upgraded"
	Downgraded Kind = "downgraded"
	// Changed is used when versions were added and removed but neither
	// side is clearly newer, or extra copies of a package appeared.
	Changed Kind = "changed"
)

// Change describes how one package differs between two lockfiles. A
// package may be installed at several versions at once (npm, uv), so both
// sides are version lists.
type Change struct {
	Name      string
	Ecosystem lockfile.Ecosystem
	Kind      Kind
	// From and To are every version before and after, newest first.
	From []string
	To   []string
	// New holds the versions present only after the change; Gone holds the
	// versions present only before it.
	New  []lockfile.Package
	Gone []lockfile.Package
	// Sources says where registry packages now come from, when that needs a
	// look. A change can have these and neither New nor Gone.
	Sources []SourceChange
}

// Compute returns the changes between two parses of the same lockfile,
// sorted by package name.
func Compute(before, after *lockfile.Lockfile) []Change {
	type side struct{ before, after map[string]lockfile.Package }
	byName := map[string]*side{}
	get := func(name string) *side {
		s, ok := byName[name]
		if !ok {
			s = &side{map[string]lockfile.Package{}, map[string]lockfile.Package{}}
			byName[name] = s
		}
		return s
	}
	eco := after.Ecosystem
	if eco == "" {
		eco = before.Ecosystem
	}
	for _, p := range before.Packages {
		get(p.Name).before[p.Version] = p
	}
	for _, p := range after.Packages {
		get(p.Name).after[p.Version] = p
	}
	src := newSourceDiff(eco, before, after)
	var out []Change
	for name, s := range byName {
		c := Change{Name: name, Ecosystem: eco}
		for v, p := range s.after {
			if old, ok := s.before[v]; ok {
				c.Sources = src.kept(c.Sources, old, p)
			} else {
				c.New = append(c.New, p)
				c.Sources = src.added(c.Sources, p)
				c.Sources = src.repository(c.Sources, slices.Collect(maps.Values(s.before)), p)
			}
		}
		for v, p := range s.before {
			if _, ok := s.after[v]; !ok {
				c.Gone = append(c.Gone, p)
			}
		}
		if len(c.New) == 0 && len(c.Gone) == 0 && len(c.Sources) == 0 {
			continue
		}
		c.From = sortedVersions(s.before)
		c.To = sortedVersions(s.after)
		sortPackages(c.New)
		sortPackages(c.Gone)
		sortSources(c.Sources)
		c.Kind = classify(c.From, c.To)
		if (c.Kind == Upgraded || c.Kind == Downgraded) && (s.before[c.From[0]].Source != "" || s.after[c.To[0]].Source != "") {
			// A commit or URL is not a version number: neither side is newer.
			c.Kind = Changed
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return src.mergeOnce(out)
}

func classify(from, to []string) Kind {
	switch {
	case len(from) == 0:
		return Added
	case len(to) == 0:
		return Removed
	}
	switch CompareVersions(to[0], from[0]) {
	case 1:
		return Upgraded
	case -1:
		return Downgraded
	}
	return Changed
}

func sortedVersions(m map[string]lockfile.Package) []string {
	out := make([]string, 0, len(m))
	for v := range m {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if c := CompareVersions(out[i], out[j]); c != 0 {
			return c > 0
		}
		return out[i] > out[j]
	})
	return out
}

func sortPackages(ps []lockfile.Package) {
	sort.Slice(ps, func(i, j int) bool {
		if c := CompareVersions(ps[i].Version, ps[j].Version); c != 0 {
			return c > 0
		}
		return ps[i].Version > ps[j].Version
	})
}
