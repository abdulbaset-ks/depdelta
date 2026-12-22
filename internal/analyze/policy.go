package analyze

import (
	"fmt"
	"slices"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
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
	// RuntimeOnly leaves vulnerabilities in dev-only changes (Change.Dev)
	// out of the severity check. Flags still count for them: malware in a
	// dev dependency runs on developer machines and in CI.
	RuntimeOnly bool
}

// Vulnerability scopes, for --vulnerability-scope and the config key.
const (
	ScopeAll     = "all"
	ScopeRuntime = "runtime"
)

// ParseScope reads a vulnerability scope: "all" (the default, also for an
// empty value) or "runtime". It returns whether only runtime changes count.
func ParseScope(s string) (runtimeOnly bool, err error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", ScopeAll:
		return false, nil
	case ScopeRuntime:
		return true, nil
	}
	return false, fmt.Errorf("unknown vulnerability scope %q (use all or runtime)", s)
}

// Counts reports whether the severity check counts the change's
// vulnerabilities under this policy. A known-malware advisory always
// counts: malware in a dev dependency runs on developer machines and in CI.
func (p Policy) Counts(c *Change) bool {
	return !(p.RuntimeOnly && c.Dev) || c.IntroducesMalware()
}

// IntroducesMalware reports whether an advisory introduced by the change
// says the package is malware.
func (c *Change) IntroducesMalware() bool {
	for _, v := range c.Introduced {
		if v.Malware {
			return true
		}
	}
	return false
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
			return p, fmt.Errorf("--fail-on: unknown value %q (use a severity: any, low, moderate, high, critical; or a flag: malicious-code, suspicious-code, not-inspected, typosquat, provenance-lost, non-registry, source-changed, install-script, recent, new-publisher, license-denied, license-changed, deprecated, major)", part)
		}
	}
	return p, nil
}

// shouldBeInspected reports whether a version the registry knows was not, or
// not fully, inspected.
func (c *Change) shouldBeInspected() bool {
	for _, n := range c.NotInspected {
		if !n.NotFound {
			return true
		}
	}
	return false
}

// ReportUnreadable turns the source of entries that depdelta could not read
// (lockfile.Unreadable) into what it means for the reader: nobody looked at
// the code. inputs are those Run was called with. Run it right after Run.
func (r *Result) ReportUnreadable(inputs []Input) {
	for i := range r.Files {
		why := map[[2]string]string{}
		for _, p := range inputs[i].After.Packages {
			if reason, ok := strings.CutPrefix(p.Source, lockfile.Unreadable); ok {
				why[[2]string{p.Name, p.Version}] = reason
			}
		}
		if len(why) == 0 {
			continue
		}
		for j := range r.Files[i].Changes {
			c := &r.Files[i].Changes[j]
			found := false
			for _, v := range newVersions(c) {
				if reason, ok := why[[2]string{c.Name, v}]; ok {
					c.NotInspected = append(c.NotInspected, NotInspected{Version: v, Reasons: []string{reason}})
					found = true
				}
			}
			if !found {
				continue
			}
			c.Host = ""
			c.Sources = slices.DeleteFunc(c.Sources, func(s string) bool { return strings.HasPrefix(s, lockfile.Unreadable) })
			if len(c.Sources) > 0 {
				c.Host = lockfile.SourceHost(c.Sources[0])
			}
			c.Flags = slices.DeleteFunc(c.Flags, func(f Flag) bool {
				return f == FlagNotInspected || f == FlagNonRegistry && len(c.Sources) == 0
			})
			c.Flags = append(c.Flags, FlagNotInspected)
			sortFlags(c.Flags)
		}
	}
}

// Violations lists why the result breaks the policy; empty means it passes.
func (r *Result) Violations(p Policy) []string {
	var out []string
	if p.VulnGate || len(p.Flags) > 0 {
		for _, path := range r.Unread {
			out = append(out, path+": could not be read, so nothing in it was checked")
		}
	}
	if len(r.AgeUnchecked) > 0 && slices.Contains(p.Flags, FlagRecent) {
		out = append(out, fmt.Sprintf("the publish date of %s could not be looked up (%s)", nameSome(r.AgeUnchecked), FlagRecent))
	}
	for _, f := range r.Files {
		for _, c := range f.Changes {
			if p.VulnGate && p.Counts(&c) {
				for _, v := range c.Introduced {
					if v.Severity == osv.Unknown || v.Severity >= p.MinSeverity {
						out = append(out, fmt.Sprintf("%s: %s %s introduces %s (%s)", f.Path, c.Name, strings.Join(v.Versions, ", "), v.ID, v.Severity))
					}
				}
			}
			all, missed := false, false
			for _, fl := range p.Flags {
				switch {
				case fl == FlagNotInspected:
					all = true
				case c.HasFlag(fl):
					out = append(out, fmt.Sprintf("%s: %s is flagged %s", f.Path, c.Name, fl))
				}
				missed = missed || fl == FlagMalicious || fl == FlagSuspicious
			}
			// Code nobody looked at cannot pass a check for bad code. Private
			// packages are the exception: see NotInspected.NotFound.
			if c.HasFlag(FlagNotInspected) && (all || missed && c.shouldBeInspected()) {
				out = append(out, fmt.Sprintf("%s: %s was not fully inspected (%s)", f.Path, c.Name, FlagNotInspected))
			}
			// The inspector reads the public registry's copy. When the lockfile
			// installs from elsewhere, that is not the code that would run.
			if missed && (c.HasFlag(FlagNonRegistry) || c.HasFlag(FlagSourceChanged)) {
				out = append(out, fmt.Sprintf("%s: %s does not install the public registry's copy, so its code was not inspected; allow the source if you trust it", f.Path, c.Name))
			}
		}
	}
	return out
}
