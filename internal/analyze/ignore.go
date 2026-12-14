package analyze

import (
	"strings"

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
func (r *Result) ApplyIgnores(entries []Ignore) {
	for fi := range r.Files {
		f := &r.Files[fi]
		for ci := range f.Changes {
			c := &f.Changes[ci]
			touched := false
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
				// Flags describe the change as a whole: an entry for one
				// version hides them only when that is the only new version.
				flagsToo := e.ID == "" && (e.Version == "" || sameSet(newVersions(c), []string{e.Version}))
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
			if touched && c.Remedy != nil {
				c.Remedy = nil
				if c.fixer != nil {
					c.Remedy = c.fixer(append(append([]Vuln{}, c.Introduced...), c.Remaining...))
				}
			}
		}
	}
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
	// A version must be one the change brings in, not a copy that was
	// already installed next to a new one.
	if e.Version != "" && !contains(newVersions(c), e.Version) {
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
