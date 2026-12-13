package analyze

import (
	"reflect"
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
)

func TestLicensePolicyAccepts(t *testing.T) {
	allow := LicensePolicy{Allow: []string{"MIT", "Apache-2.0", "BSD-3-Clause"}, Deny: []string{"GPL-3.0-only"}}
	deny := LicensePolicy{Deny: []string{"GPL-3.0-only", "AGPL-3.0-only"}}
	cases := []struct {
		policy LicensePolicy
		expr   string
		want   bool
	}{
		{allow, "MIT", true},
		{allow, "mit", true},
		{allow, "ISC", false},
		{allow, "GPL-3.0-only", false},
		{allow, "MIT OR GPL-3.0-only", true},
		{allow, "MIT AND GPL-3.0-only", false},
		{allow, "(MIT AND BSD-3-Clause)", true},
		{allow, "Apache-2.0 AND (MIT OR ISC)", true},
		{allow, "Apache-2.0 AND (ISC OR 0BSD)", false},
		{allow, "Apache-2.0 WITH LLVM-exception", true},
		{allow, "MIT or Apache-2.0", true},
		{allow, "SEE LICENSE IN LICENSE.md", false},
		{allow, "MIT AND", false},
		{deny, "SEE LICENSE IN LICENSE.md", true},
		{deny, "ISC", true},
		{deny, "MIT AND AGPL-3.0-only", false},
		{deny, "MIT OR AGPL-3.0-only", true},
		{LicensePolicy{}, "anything", true},
	}
	for _, c := range cases {
		if got := c.policy.Accepts(c.expr); got != c.want {
			t.Errorf("%+v.Accepts(%q) = %v, want %v", c.policy, c.expr, got, c.want)
		}
	}
}

func configResult() *Result {
	vuln := func(id string, aliases ...string) Vuln {
		return Vuln{Vuln: osv.Vuln{ID: id, Aliases: aliases, Severity: osv.High}, Versions: []string{"x"}}
	}
	return &Result{Files: []File{{Path: "package-lock.json", Ecosystem: lockfile.Npm, Changes: []Change{
		{Name: "lodash", Kind: diff.Upgraded, From: []string{"4.17.20"}, To: []string{"4.17.21"}, License: "MIT",
			Introduced: []Vuln{vuln("GHSA-aaaa", "CVE-2026-1"), vuln("GHSA-bbbb")}, Flags: []Flag{FlagVulnerable}},
		{Name: "gpl-thing", Kind: diff.Added, To: []string{"1.0.0"}, License: "GPL-3.0-only", Flags: []Flag{FlagRecent}},
		{Name: "unknown-license", Kind: diff.Added, To: []string{"1.0.0"}},
		{Name: "old-gpl", Kind: diff.Removed, From: []string{"1.0.0"}, License: "GPL-3.0-only"},
		{Name: "scripty", Kind: diff.Added, To: []string{"2.0.0"}, License: "ISC", Flags: []Flag{FlagInstallScript}},
	}}}}
}

func TestApplyLicensePolicy(t *testing.T) {
	r := configResult()
	r.ApplyLicensePolicy(LicensePolicy{Deny: []string{"GPL-3.0-only"}})
	var flagged []string
	for _, c := range r.Files[0].Changes {
		if c.HasFlag(FlagLicenseDenied) {
			flagged = append(flagged, c.Name)
		}
	}
	if !reflect.DeepEqual(flagged, []string{"gpl-thing"}) {
		t.Errorf("flagged %v", flagged)
	}
	if got := r.Files[0].Changes[1].Flags; !reflect.DeepEqual(got, []Flag{FlagRecent, FlagLicenseDenied}) {
		t.Errorf("flags not in display order: %v", got)
	}
	if v := r.Violations(Policy{Flags: []Flag{FlagLicenseDenied}}); len(v) != 1 {
		t.Errorf("violations = %v", v)
	}
}

func TestApplyIgnores(t *testing.T) {
	cases := []struct {
		name    string
		entries []Ignore
		want    []Ignored
		// left is the vulnerabilities still introduced in lodash.
		left []string
	}{
		{"by alias", []Ignore{{ID: "cve-2026-1", Reason: "not reachable", Expires: "2027-01-31"}},
			[]Ignored{{Path: "package-lock.json", Package: "lodash", Versions: []string{"4.17.21"}, Vulns: []string{"GHSA-aaaa"}, Reason: "not reachable", Expires: "2027-01-31"}},
			[]string{"GHSA-bbbb"}},
		{"id limited to another package", []Ignore{{ID: "GHSA-aaaa", Package: "other", Reason: "r"}}, nil, []string{"GHSA-aaaa", "GHSA-bbbb"}},
		{"whole package", []Ignore{{Package: "lodash", Reason: "r"}},
			[]Ignored{{Path: "package-lock.json", Package: "lodash", Versions: []string{"4.17.21"}, Vulns: []string{"GHSA-aaaa", "GHSA-bbbb"}, Reason: "r"}},
			nil},
		{"version mismatch", []Ignore{{Package: "lodash", Version: "4.17.20", Reason: "r"}}, nil, []string{"GHSA-aaaa", "GHSA-bbbb"}},
		{"ecosystem mismatch", []Ignore{{Package: "lodash", Ecosystem: "PyPI", Reason: "r"}}, nil, []string{"GHSA-aaaa", "GHSA-bbbb"}},
		{"flags of a package", []Ignore{{Package: "scripty", Version: "2.0.0", Ecosystem: "npm", Reason: "builds a native addon"}},
			[]Ignored{{Path: "package-lock.json", Package: "scripty", Versions: []string{"2.0.0"}, Flags: []Flag{FlagInstallScript}, Reason: "builds a native addon"}},
			[]string{"GHSA-aaaa", "GHSA-bbbb"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := configResult()
			r.ApplyIgnores(c.entries)
			if !reflect.DeepEqual(r.Ignored, c.want) {
				t.Errorf("ignored = %+v\nwant      %+v", r.Ignored, c.want)
			}
			lodash := r.Files[0].Changes[0]
			var left []string
			for _, v := range lodash.Introduced {
				left = append(left, v.ID)
			}
			if !reflect.DeepEqual(left, c.left) {
				t.Errorf("left %v, want %v", left, c.left)
			}
			if lodash.HasFlag(FlagVulnerable) != (len(left) > 0) {
				t.Errorf("vulnerable flag %v with %d vulns left", lodash.Flags, len(left))
			}
			fails := len(r.Violations(Policy{VulnGate: true, MinSeverity: osv.Low, Flags: []Flag{FlagInstallScript}}))
			want := len(left)
			if r.Files[0].Changes[4].HasFlag(FlagInstallScript) {
				want++
			}
			if fails != want {
				t.Errorf("%d violations, want %d", fails, want)
			}
		})
	}
}

func TestIgnoreExcusesLicense(t *testing.T) {
	r := configResult()
	r.ApplyLicensePolicy(LicensePolicy{Allow: []string{"MIT", "ISC"}})
	r.ApplyIgnores([]Ignore{{Package: "gpl-thing", Reason: "internal tool, approved by legal"}})
	if v := r.Violations(Policy{Flags: []Flag{FlagLicenseDenied}}); len(v) != 0 {
		t.Errorf("violations = %v", v)
	}
	if len(r.Ignored) != 1 || !reflect.DeepEqual(r.Ignored[0].Flags, []Flag{FlagRecent, FlagLicenseDenied}) {
		t.Errorf("ignored = %+v", r.Ignored)
	}
}

// A license string comes from an untrusted lockfile; deep nesting must not
// overflow the stack.
func TestLicenseDeepNesting(t *testing.T) {
	p := LicensePolicy{Allow: []string{"MIT"}}
	deep := strings.Repeat("(", 5_000_000) + "MIT" + strings.Repeat(")", 5_000_000)
	if p.Accepts(deep) {
		t.Error("a 5,000,000-level expression was accepted by an allow list")
	}
	if !p.Accepts("((((MIT))))") {
		t.Error("shallow nesting should still be understood")
	}
}
