package analyze

import (
	"slices"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// Ignore suppresses findings the project has reviewed and accepted. ID
// matches a vulnerability by its id or any alias; Package, Version and
// Ecosystem narrow which changes it applies to. Without an ID, every
// finding of the matching packages is suppressed.
type Ignore struct {
	ID        string
	Package   string
	Version   string
	Ecosystem string
	Reason    string
	// Expires is the last day the entry applies (YYYY-MM-DD), for display.
	Expires string
}

// Ignored records what an ignore entry suppressed, so that suppression is
// never silent.
type Ignored struct {
	Path     string   `json:"path"`
	Package  string   `json:"package"`
	Versions []string `json:"versions,omitempty"`
	Vulns    []string `json:"vulns,omitempty"`
	Flags    []Flag   `json:"flags,omitempty"`
	Reason   string   `json:"reason"`
	Expires  string   `json:"expires,omitempty"`
}

// Count is the number of findings suppressed.
func (i Ignored) Count() int { return len(i.Vulns) + len(i.Flags) }

// ApplyIgnores removes the findings entries match and records them in
// r.Ignored. Run it after ApplyLicensePolicy so packages can be excused
// from the license policy too. The package fix suggestion is recomputed
// from what is left, so an ignored flaw does not drive it.
//
// A change can speak for a registry on behalf of other packages (see
// diff.SourceChange.Others). When its flags are ignored, the next package
// that is not ignored takes over, so run ApplySourcePolicy again after this.
func (r *Result) ApplyIgnores(entries []Ignore) {
	for fi := range r.Files {
		f := &r.Files[fi]
		var orphans []diff.SourceChange
		for ci := range f.Changes {
			c := &f.Changes[ci]
			touched := false
			flagged := sourceFlagged(c)
			for _, e := range entries {
				if !e.matches(f, c) {
					continue
				}
				rec := Ignored{Path: f.Path, Package: c.Name, Versions: c.To, Reason: e.Reason, Expires: e.Expires}
				if e.Version != "" {
					rec.Versions = []string{e.Version}
				}
				c.Introduced = e.filter(c.Introduced, &rec)
				c.Remaining = e.filter(c.Remaining, &rec)
				flagsToo := e.hidesFlags(c)
				var flags []Flag
				for _, fl := range c.Flags {
					switch {
					case fl == FlagVulnerable && len(c.Introduced) == 0:
						// Every introduced vulnerability is ignored.
					case fl != FlagVulnerable && flagsToo:
						rec.Flags = append(rec.Flags, fl)
					default:
						flags = append(flags, fl)
					}
				}
				c.Flags = flags
				if rec.Count() > 0 {
					r.Ignored = append(r.Ignored, rec)
					touched = true
				}
			}
			if flagged && !sourceFlagged(c) {
				for i := range c.SourceChanges {
					if s := &c.SourceChanges[i]; len(s.OtherChanges) > 0 {
						orphans = append(orphans, *s)
						s.Others, s.OtherChanges = 0, nil
					}
				}
			}
			if touched && c.Remedy != nil {
				c.Remedy = nil
				if c.fixer != nil {
					c.Remedy = c.fixer(append(append([]Vuln{}, c.Introduced...), c.Remaining...))
				}
			}
		}
		for _, s := range orphans {
			r.passOn(f, s, entries)
		}
	}
}

func sourceFlagged(c *Change) bool {
	return c.HasFlag(FlagNonRegistry) || c.HasFlag(FlagSourceChanged)
}

// passOn reports a source change on the first of its other packages that no
// entry ignores.
func (r *Result) passOn(f *File, s diff.SourceChange, entries []Ignore) {
	for i, other := range s.OtherChanges {
		// The package may have a change of its own, or none that was worth
		// showing so far.
		c := Change{Name: other.Name, Kind: other.Kind, From: other.From, To: other.To}
		at := slices.IndexFunc(f.Changes, func(x Change) bool { return x.Name == other.Name })
		if at >= 0 {
			c = f.Changes[at]
		}
		had := slices.Clone(c.Flags)
		moved := slices.Clone(other.Sources)
		moved[0].OtherChanges = s.OtherChanges[i+1:]
		moved[0].Others = len(moved[0].OtherChanges)
		c.Flags = slices.DeleteFunc(slices.Clone(c.Flags), func(fl Flag) bool { return fl == FlagSourceChanged || fl == FlagNonRegistry })
		c.Sources = slices.Clone(c.Sources)
		c.addSourceChanges(append(slices.Clone(c.SourceChanges), moved...))
		if len(c.Sources) > 0 {
			c.Flags = append(c.Flags, FlagNonRegistry)
		}
		sortFlags(c.Flags)

		ignored := slices.IndexFunc(entries, func(e Ignore) bool { return e.matches(f, &c) && e.hidesFlags(&c) })
		if ignored < 0 {
			if at >= 0 {
				f.Changes[at] = c
				return
			}
			f.Changes = append(f.Changes, c)
			slices.SortStableFunc(f.Changes, func(a, b Change) int { return strings.Compare(a.Name, b.Name) })
			return
		}
		e := entries[ignored]
		rec := Ignored{Path: f.Path, Package: c.Name, Versions: c.To, Reason: e.Reason, Expires: e.Expires}
		for _, fl := range c.Flags {
			if (fl == FlagNonRegistry || fl == FlagSourceChanged) && !slices.Contains(had, fl) {
				rec.Flags = append(rec.Flags, fl)
			}
		}
		if rec.Count() > 0 {
			r.Ignored = append(r.Ignored, rec)
		}
	}
}

// hidesFlags reports whether an entry that matches c covers its flags. They
// describe the change as a whole, so an entry for one version does only when
// the change is about no other.
func (e Ignore) hidesFlags(c *Change) bool {
	return e.ID == "" && (e.Version == "" || sameSet(versionsAtIssue(c), []string{e.Version}))
}

// filter drops the vulnerabilities e covers. With a version, only flaws
// that affect nothing but that version are covered.
func (e Ignore) filter(vs []Vuln, rec *Ignored) []Vuln {
	var kept []Vuln
	for _, v := range vs {
		idOK := e.ID == "" || hasID(v, e.ID)
		versionOK := e.Version == "" || sameSet(v.Versions, []string{e.Version})
		if idOK && versionOK {
			rec.Vulns = append(rec.Vulns, v.ID)
		} else {
			kept = append(kept, v)
		}
	}
	return kept
}

func (e Ignore) matches(f *File, c *Change) bool {
	if len(c.To) == 0 {
		return false // a removal brings in nothing to suppress
	}
	if e.Package != "" && !strings.EqualFold(e.Package, c.Name) && !(f.Ecosystem == lockfile.PyPI && lockfile.SameName(lockfile.PyPI, e.Package, c.Name)) {
		return false
	}
	// A version must be one the change brings in or moves, not a copy that
	// was already installed next to a new one.
	if e.Version != "" && !contains(versionsAtIssue(c), e.Version) {
		return false
	}
	return e.Ecosystem == "" || strings.EqualFold(e.Ecosystem, string(f.Ecosystem))
}

// newVersions are the versions present after the change and not before.
func newVersions(c *Change) []string {
	var out []string
	for _, v := range c.To {
		if !contains(c.From, v) {
			out = append(out, v)
		}
	}
	return out
}

// versionsAtIssue are the new versions and those that kept their number but
// come from somewhere else or have other content.
func versionsAtIssue(c *Change) []string {
	out := newVersions(c)
	for _, s := range c.SourceChanges {
		if s.Moved() && !contains(out, s.Version) {
			out = append(out, s.Version)
		}
	}
	return out
}

func sameSet(a, b []string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return len(a) == 0 && len(b) == 0
	}
	for _, x := range a {
		if !contains(b, x) {
			return false
		}
	}
	return true
}

func hasID(v Vuln, id string) bool {
	for _, x := range ids(v.Vuln) {
		if strings.EqualFold(x, id) {
			return true
		}
	}
	return false
}
