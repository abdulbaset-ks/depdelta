package analyze

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
)

func dev(name, version string) lockfile.Package {
	pkg := p(name, version)
	pkg.Dev = true
	return pkg
}

func TestChangeDev(t *testing.T) {
	o, d := servers(t)
	before := npm("package-lock.json", p("lib", "1.0.0"), p("multi", "0.5.0"), dev("gone", "1.0.0"), p("kept", "1.0.0"))
	after := npm("package-lock.json",
		dev("lib", "2.0.0"),                        // upgraded, dev now
		p("multi", "0.5.0"), dev("multi", "1.0.0"), // a runtime copy is kept; the new one is dev
		dev("fresh", "1.0.0"), p("fresh", "2.0.0"), // one new version is runtime
		dev("kept", "1.0.0"), // the same version, now marked dev
	)
	res, err := Run(context.Background(), []Input{{before, after}}, Options{OSV: o, DepsDev: d, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, c := range res.Files[0].Changes {
		got[c.Name] = c.Dev
	}
	want := map[string]bool{
		"lib":   true,
		"multi": true, // only the new version decides: its vulnerabilities are the ones introduced
		"fresh": false,
		"gone":  false, // removed: no new version, so not dev
	}
	if _, ok := got["kept"]; ok {
		t.Error("kept: the same version marked dev is not a change")
	}
	for name, w := range want {
		if g, ok := got[name]; !ok || g != w {
			t.Errorf("%s: dev = %v (present %v), want %v", name, g, ok, w)
		}
	}
}

func TestRuntimeOnlyPolicy(t *testing.T) {
	o, d := servers(t)
	before := npm("package-lock.json", p("lib", "1.0.0"))
	scripty := dev("scripty", "1.1.0")
	scripty.InstallScript = true
	// lib (dev) introduces GHSA-new (high); multi (runtime) introduces
	// GHSA-kept (unknown); fresh (dev) introduces GHSA-crit.
	after := npm("package-lock.json", dev("lib", "2.0.0"), p("multi", "1.0.0"), dev("fresh", "1.0.0"), scripty)
	res, err := Run(context.Background(), []Input{{before, after}}, Options{OSV: o, DepsDev: d, MinAge: 7 * 24 * time.Hour, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		spec        string
		runtimeOnly bool
		want        int
	}{
		{"any", false, 3},
		{"any", true, 1}, // only multi
		{"critical", true, 1},
		// Flags on dev changes still fail: install-script on scripty,
		// deprecated and recent on lib.
		{"install-script", true, 1},
		{"deprecated,recent", true, 2},
		{"high,install-script", true, 2},
		{"none", true, 0},
	}
	for _, c := range cases {
		pol, err := ParsePolicy(c.spec)
		if err != nil {
			t.Fatal(err)
		}
		pol.RuntimeOnly = c.runtimeOnly
		if got := res.Violations(pol); len(got) != c.want {
			t.Errorf("--fail-on %s (runtime only %v): %d violations %v, want %d", c.spec, c.runtimeOnly, len(got), got, c.want)
		}
	}
	// The vulnerabilities stay in the result, for the report.
	for _, c := range res.Files[0].Changes {
		if c.Name == "lib" && (len(c.Introduced) == 0 || !c.Dev || !c.HasFlag(FlagVulnerable)) {
			t.Errorf("lib = %+v, want dev with its vulnerabilities kept", c)
		}
	}
}

func TestParseScope(t *testing.T) {
	for in, want := range map[string]bool{"": false, "all": false, "ALL": false, "runtime": true, " Runtime ": true} {
		got, err := ParseScope(in)
		if err != nil || got != want {
			t.Errorf("ParseScope(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"dev", "prod", "runtime-only", "none"} {
		if _, err := ParseScope(bad); err == nil {
			t.Errorf("ParseScope(%q) should fail", bad)
		}
	}
}

// A known-malware advisory fails the check even in a dev dependency: the
// package runs on developer machines and in CI either way.
func TestRuntimeOnlyCountsMalware(t *testing.T) {
	res := &Result{Files: []File{{Path: "package-lock.json", Changes: []Change{
		{Name: "flaw", Dev: true, Introduced: []Vuln{{Vuln: osv.Vuln{ID: "GHSA-x", Severity: osv.Critical}, Versions: []string{"1.0.0"}}}},
		{Name: "evil", Dev: true, Introduced: []Vuln{{Vuln: osv.Vuln{ID: "MAL-2026-1", Severity: osv.Critical, Malware: true}, Versions: []string{"1.0.0"}}}},
	}}}}
	pol, err := ParsePolicy("critical")
	if err != nil {
		t.Fatal(err)
	}
	pol.RuntimeOnly = true
	got := res.Violations(pol)
	if len(got) != 1 || !strings.Contains(got[0], "MAL-2026-1") {
		t.Errorf("violations = %q, want only the malware advisory", got)
	}
}
