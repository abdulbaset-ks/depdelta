package analyze

import (
	"fmt"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/osv"
)

// Policy decides when depdelta should exit with a failure.
type Policy struct {
	// MinSeverity fails on introduced vulnerabilities at or above it.
	// Vulnerabilities with unknown severity also fail, to be safe.
	MinSeverity osv.Severity
	// VulnGate is true when vulnerabilities are checked at all.
	VulnGate bool
	// Flags fail when any change carries them.
	Flags []Flag
}

// ParsePolicy reads a --fail-on value: a comma-separated list of at most one
// severity (low, moderate, high, critical, or "any" for every vulnerability)
// and any number of flag names. "none" or "" disables failing.
func ParsePolicy(s string) (Policy, error) {
	var p Policy
	for _, part := range strings.Split(s, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" || part == "none" {
			continue
		}
		if part == "any" || part == string(FlagVulnerable) {
			part = "unknown"
		}
		if sev, ok := osv.ParseSeverity(part); ok {
			if p.VulnGate {
				return p, fmt.Errorf("--fail-on: more than one severity given")
			}
			p.VulnGate, p.MinSeverity = true, sev
			continue
		}
		found := false
		for _, f := range AllFlags {
			if string(f) == part && f != FlagVulnerable {
				p.Flags = append(p.Flags, f)
				found = true
			}
		}
		if !found {
			return p, fmt.Errorf("--fail-on: unknown value %q (use a severity: any, low, moderate, high, critical; or a flag: malicious-code, suspicious-code, typosquat, provenance-lost, non-registry, install-script, recent, new-publisher, license-denied, license-changed, deprecated, major)", part)
		}
	}
	return p, nil
}

// Violations lists why the result breaks the policy; empty means it passes.
func (r *Result) Violations(p Policy) []string {
	var out []string
	for _, f := range r.Files {
		for _, c := range f.Changes {
			if p.VulnGate {
				for _, v := range c.Introduced {
					if v.Severity == osv.Unknown || v.Severity >= p.MinSeverity {
						out = append(out, fmt.Sprintf("%s: %s %s introduces %s (%s)", f.Path, c.Name, strings.Join(v.Versions, ", "), v.ID, v.Severity))
					}
				}
			}
			for _, fl := range p.Flags {
				if c.HasFlag(fl) {
					out = append(out, fmt.Sprintf("%s: %s is flagged %s", f.Path, c.Name, fl))
				}
			}
		}
	}
	return out
}
