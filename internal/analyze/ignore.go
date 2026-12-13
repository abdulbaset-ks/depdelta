package analyze

import "strings"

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
// from the license policy too.
func (r *Result) ApplyIgnores(entries []Ignore) {
	for fi := range r.Files {
		f := &r.Files[fi]
		for ci := range f.Changes {
			c := &f.Changes[ci]
			for _, e := range entries {
				if !e.matches(f, c) {
					continue
				}
				rec := Ignored{Path: f.Path, Package: c.Name, Versions: c.To, Reason: e.Reason, Expires: e.Expires}
				var kept []Vuln
				for _, v := range c.Introduced {
					if e.ID == "" || hasID(v, e.ID) {
						rec.Vulns = append(rec.Vulns, v.ID)
					} else {
						kept = append(kept, v)
					}
				}
				c.Introduced = kept
				var flags []Flag
				for _, fl := range c.Flags {
					switch {
					case fl == FlagVulnerable && len(c.Introduced) == 0:
						// Every introduced vulnerability is ignored.
					case fl != FlagVulnerable && e.ID == "":
						rec.Flags = append(rec.Flags, fl)
					default:
						flags = append(flags, fl)
					}
				}
				c.Flags = flags
				if rec.Count() > 0 {
					r.Ignored = append(r.Ignored, rec)
				}
			}
		}
	}
}

func (e Ignore) matches(f *File, c *Change) bool {
	if len(c.To) == 0 {
		return false // a removal brings in nothing to suppress
	}
	if e.Package != "" && !strings.EqualFold(e.Package, c.Name) {
		return false
	}
	if e.Version != "" && !contains(c.To, e.Version) {
		return false
	}
	return e.Ecosystem == "" || strings.EqualFold(e.Ecosystem, string(f.Ecosystem))
}

func hasID(v Vuln, id string) bool {
	for _, x := range ids(v.Vuln) {
		if strings.EqualFold(x, id) {
			return true
		}
	}
	return false
}
