package analyze

import (
	"strings"
)

// LicensePolicy lists SPDX license ids a project accepts or refuses.
type LicensePolicy struct {
	// Allow, when not empty, is the only licenses accepted.
	Allow []string
	// Deny is licenses never accepted, even when also allowed.
	Deny []string
}

// Empty reports whether the policy accepts everything.
func (p LicensePolicy) Empty() bool { return len(p.Allow) == 0 && len(p.Deny) == 0 }

// accepts judges a single license id.
func (p LicensePolicy) accepts(id string) bool {
	for _, d := range p.Deny {
		if strings.EqualFold(d, id) {
			return false
		}
	}
	if len(p.Allow) == 0 {
		return true
	}
	for _, a := range p.Allow {
		if strings.EqualFold(a, id) {
			return true
		}
	}
	return false
}

// Accepts judges a license expression such as "MIT OR GPL-3.0-only": with
// OR one acceptable choice is enough, with AND every part must be acceptable.
func (p LicensePolicy) Accepts(expr string) bool {
	tokens := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(expr))
	e := &licenseExpr{tokens: tokens, accepts: p.accepts}
	ok, valid := e.or()
	if !valid || e.pos != len(tokens) {
		// Not an SPDX expression ("SEE LICENSE IN LICENSE.txt"): judge the
		// text as a whole, so an allow list still catches it.
		return p.accepts(strings.TrimSpace(expr))
	}
	return ok
}

// licenseExpr evaluates SPDX expressions by recursive descent.
type licenseExpr struct {
	tokens  []string
	pos     int
	depth   int
	accepts func(string) bool
}

// maxLicenseDepth bounds parenthesis nesting. A license comes from an
// untrusted lockfile or registry, and deep nesting would otherwise exhaust
// the stack; anything deeper is not a real expression and is judged as text.
const maxLicenseDepth = 32

func (e *licenseExpr) next(word string) bool {
	if e.pos < len(e.tokens) && strings.EqualFold(e.tokens[e.pos], word) {
		e.pos++
		return true
	}
	return false
}

func (e *licenseExpr) or() (ok, valid bool) {
	ok, valid = e.and()
	for valid && e.next("OR") {
		var right bool
		right, valid = e.and()
		ok = ok || right
	}
	return ok, valid
}

func (e *licenseExpr) and() (ok, valid bool) {
	ok, valid = e.atom()
	for valid && e.next("AND") {
		var right bool
		right, valid = e.atom()
		ok = ok && right
	}
	return ok, valid
}

func (e *licenseExpr) atom() (ok, valid bool) {
	if e.next("(") {
		if e.depth >= maxLicenseDepth {
			return false, false
		}
		e.depth++
		ok, valid = e.or()
		e.depth--
		return ok, valid && e.next(")")
	}
	if e.pos >= len(e.tokens) {
		return false, false
	}
	id := e.tokens[e.pos]
	switch strings.ToUpper(id) {
	case "AND", "OR", "WITH", ")":
		return false, false
	}
	e.pos++
	// An exception ("GPL-2.0 WITH Classpath-exception-2.0") only adds
	// permissions, so the base license decides.
	if e.next("WITH") {
		if e.pos >= len(e.tokens) {
			return false, false
		}
		e.pos++
	}
	return e.accepts(id), true
}

// ApplyLicensePolicy flags every new or changed package whose known license
// the policy does not accept. Packages with an unknown license are left alone.
func (r *Result) ApplyLicensePolicy(p LicensePolicy) {
	if p.Empty() {
		return
	}
	for fi := range r.Files {
		for ci := range r.Files[fi].Changes {
			c := &r.Files[fi].Changes[ci]
			if len(c.To) == 0 || c.HasFlag(FlagLicenseDenied) {
				continue
			}
			denied := c.License != "" && !p.Accepts(c.License)
			for vi := range c.Versions {
				if v := &c.Versions[vi]; v.License != "" && !p.Accepts(v.License) {
					v.Flags = append(v.Flags, FlagLicenseDenied)
					sortFlags(v.Flags)
					denied = true
				}
			}
			if !denied {
				continue
			}
			c.Flags = append(c.Flags, FlagLicenseDenied)
			sortFlags(c.Flags)
		}
	}
}
