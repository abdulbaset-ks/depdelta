package diff

import (
	"slices"
	"sort"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// SourceChange says that a version downloads from somewhere, or must hash
// to something, that a reviewer should know about. There are two kinds,
// which can come together:
//
//   - The version was there before, but its registry or its digest changed.
//   - Its registry is new to the lockfile, and not the public one (NewHost).
//
// For Packagist, which only points to repositories, the version may be new too
// (From says where the older one was) and From and To are repositories.
type SourceChange struct {
	Version string `json:"version"`
	// From lists the registries before the change, as URLs. It is empty for
	// a new version from a registry, and when the lockfile did not say.
	From []string `json:"from,omitempty"`
	// To is the registry the version comes from now, when that is what
	// changed.
	To string `json:"to,omitempty"`
	// NewHost is true when To is neither the ecosystem's public registry nor
	// one the lockfile used before.
	NewHost bool `json:"new_host,omitempty"`
	// DigestChanged is true when the lockfile expects other content than
	// before under the same version.
	DigestChanged bool `json:"digest_changed,omitempty"`
	// Others counts further packages that moved to the same registry and
	// are not listed one by one; see sourceDiff.
	Others int `json:"others,omitempty"`
	// OtherChanges are those packages' own changes, of which Sources holds
	// only this one. They let another package speak for the registry when the
	// first is ignored.
	OtherChanges []Change `json:"-"`

	// once marks a change that is reported for one package on behalf of
	// every package with the same registry.
	once bool
}

// Moved reports whether a version that was there before now comes from
// another registry or has another digest.
func (s SourceChange) Moved() bool { return s.DigestChanged || len(s.From) > 0 }

// sourceDiff finds source changes. A project may use one private registry
// for everything, so a registry is judged against those the lockfile used
// before, and these cases are reported once per registry, not per package:
//
//   - The lockfile is new, or replaces one of another format: there is
//     nothing to compare with.
//   - The versions moved with an unchanged digest, so their content is
//     known to be the same: a switch to a mirror.
//   - requirements.txt names the registry, in one line for all packages.
//   - More than maxListed new versions come from the same new registry: a
//     mirror taken into use along with upgrades, or a vendor's own index.
//
// A version with a changed digest is always reported on its own.
type sourceDiff struct {
	eco     lockfile.Ecosystem
	known   map[string]bool // registry keys the lockfile used before
	keys    map[string]string
	allOnce bool
}

// maxListed is how many packages from one new registry are reported one by
// one.
const maxListed = 10

func newSourceDiff(eco lockfile.Ecosystem, before, after *lockfile.Lockfile) *sourceDiff {
	d := &sourceDiff{eco: eco, known: map[string]bool{}, keys: map[string]string{}}
	registry := false
	for _, p := range before.Packages {
		registry = registry || p.Source == ""
		for _, r := range p.Registries {
			d.known[d.key(r)] = true
		}
	}
	d.allOnce = !registry || before.Format != after.Format || after.Format == lockfile.FormatRequirements
	return d
}

func (d *sourceDiff) key(registry string) string {
	k, ok := d.keys[registry]
	if !ok {
		k = lockfile.RegistryKey(d.eco, registry)
		d.keys[registry] = k
	}
	return k
}

func (d *sourceDiff) isNew(registry string) bool {
	k := d.key(registry)
	return k != lockfile.PublicRegistry && !d.known[k]
}

// added appends the source changes of a new version.
func (d *sourceDiff) added(out []SourceChange, p lockfile.Package) []SourceChange {
	for i, r := range p.Registries {
		if d.isNew(r) && !d.listed(p.Registries[:i], r) {
			out = append(out, SourceChange{Version: p.Version, To: r, NewHost: true, once: d.allOnce})
		}
	}
	return out
}

// kept appends the source changes of a version present before and after.
func (d *sourceDiff) kept(out []SourceChange, old, p lockfile.Package) []SourceChange {
	out = d.repository(out, []lockfile.Package{old}, p)
	digest := lockfile.CompareDigests(d.eco, old.Digests, p.Digests)
	differs := digest == lockfile.DigestDiffers
	moved := false
	for i, r := range p.Registries {
		if d.listed(old.Registries, r) || d.listed(p.Registries[:i], r) {
			continue
		}
		if len(old.Registries) == 0 && !d.isNew(r) {
			continue // the lockfile now says what it did not say before
		}
		moved = true
		from := slices.Clone(old.Registries)
		sort.Strings(from)
		out = append(out, SourceChange{Version: p.Version, From: from, To: r, NewHost: d.isNew(r), DigestChanged: differs,
			once: !differs && (d.allOnce || digest == lockfile.DigestSame)})
	}
	if differs && !moved {
		out = append(out, SourceChange{Version: p.Version, DigestChanged: true})
	}
	return out
}

// repository appends a source change when p comes from a repository that none
// of the older versions came from. Packages do move, but a fork under the
// package's own name looks just the same.
func (d *sourceDiff) repository(out []SourceChange, before []lockfile.Package, p lockfile.Package) []SourceChange {
	var from []string
	for _, b := range before {
		for _, r := range b.Repositories {
			if !slices.Contains(from, r) {
				from = append(from, r)
			}
		}
	}
	if len(from) == 0 {
		return out
	}
	sort.Strings(from)
	for _, r := range p.Repositories {
		if !slices.Contains(from, r) {
			out = append(out, SourceChange{Version: p.Version, From: from, To: r})
		}
	}
	return out
}

// listed reports whether registries holds one run by the same party as r.
func (d *sourceDiff) listed(registries []string, r string) bool {
	return slices.ContainsFunc(registries, func(x string) bool { return x == r || d.key(x) == d.key(r) })
}

// mergeOnce keeps one of the source changes that are reported once per
// registry, on a change that has new versions if possible, counts the other
// packages in it, and drops changes that have nothing else to show.
func (d *sourceDiff) mergeOnce(changes []Change) []Change {
	perHost := map[string]int{}
	for _, c := range changes {
		for _, s := range c.Sources {
			if s.NewHost && !s.DigestChanged {
				perHost[d.key(s.To)]++
			}
		}
	}
	type place struct{ change, source int }
	first := map[string]place{} // by registry URL
	for i, c := range changes {
		for j := range c.Sources {
			s := &c.Sources[j]
			s.once = s.once || (s.NewHost && !s.DigestChanged && perHost[d.key(s.To)] > maxListed)
			if !s.once {
				continue
			}
			k := s.To
			if at, ok := first[k]; !ok || (len(changes[at.change].New) == 0 && len(c.New) > 0) {
				first[k] = place{i, j}
			}
		}
	}
	if len(first) == 0 {
		return changes
	}
	others := map[string][]Change{}
	for i, c := range changes {
		for j, s := range c.Sources {
			k := s.To
			if at := first[k]; !s.once || at.change == i {
				continue
			} else if n := len(others[k]); n > 0 && others[k][n-1].Name == c.Name {
				others[k][n-1].Sources = append(others[k][n-1].Sources, s)
			} else {
				own := c
				own.Sources = c.Sources[j : j+1 : j+1]
				others[k] = append(others[k], own)
			}
		}
	}
	kept := make([]Change, 0, len(changes))
	for i, c := range changes {
		var sources []SourceChange
		for j, s := range c.Sources {
			if k := s.To; !s.once {
				sources = append(sources, s)
			} else if first[k] == (place{i, j}) {
				// As above, those with new versions first.
				slices.SortStableFunc(others[k], func(a, b Change) int { return min(1, len(b.New)) - min(1, len(a.New)) })
				s.OtherChanges = others[k]
				s.Others = len(s.OtherChanges)
				sources = append(sources, s)
			}
		}
		c.Sources = sources
		if len(c.New) > 0 || len(c.Gone) > 0 || len(c.Sources) > 0 {
			kept = append(kept, c)
		}
	}
	return kept
}

func sortSources(s []SourceChange) {
	sort.Slice(s, func(i, j int) bool {
		if c := CompareVersions(s[i].Version, s[j].Version); c != 0 {
			return c > 0
		}
		return strings.Compare(s[i].Version+" "+s[i].To, s[j].Version+" "+s[j].To) < 0
	})
}
