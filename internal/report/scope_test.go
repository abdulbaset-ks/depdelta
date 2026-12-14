package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
)

// devData has one runtime and one dev change, each with a vulnerability.
func devData(runtimeOnly bool) Data {
	vuln := func(id string) []analyze.Vuln {
		return []analyze.Vuln{{Vuln: osv.Vuln{ID: id, Severity: osv.High, Summary: "flaw"}, Versions: []string{"2.0.0"}}}
	}
	return Data{
		Result: &analyze.Result{VulnsChecked: true, Files: []analyze.File{{
			Path: "package-lock.json", Format: lockfile.FormatNpm, Ecosystem: lockfile.Npm,
			Changes: []analyze.Change{
				{Name: "app-lib", Kind: diff.Upgraded, From: []string{"1.0.0"}, To: []string{"2.0.0"}, Introduced: vuln("GHSA-run"), Flags: []analyze.Flag{analyze.FlagVulnerable}},
				{Name: "test-tool", Kind: diff.Upgraded, From: []string{"1.0.0"}, To: []string{"2.0.0"}, Dev: true, Introduced: vuln("GHSA-dev"), Flags: []analyze.Flag{analyze.FlagVulnerable}},
			},
		}}},
		Violations:  []string{"package-lock.json: app-lib 2.0.0 introduces GHSA-run (high)"},
		Policy:      "high",
		Now:         now,
		RuntimeOnly: runtimeOnly,
	}
}

func render(t *testing.T, d Data) map[string]string {
	t.Helper()
	out := map[string]string{}
	for name, f := range map[string]func(*bytes.Buffer) error{
		"text":     func(b *bytes.Buffer) error { return Text(b, d, TextOptions{}) },
		"markdown": func(b *bytes.Buffer) error { return Markdown(b, d) },
		"json":     func(b *bytes.Buffer) error { return JSON(b, d) },
		"sarif":    func(b *bytes.Buffer) error { return SARIF(b, d) },
	} {
		var b bytes.Buffer
		if err := f(&b); err != nil {
			t.Fatal(err)
		}
		out[name] = b.String()
	}
	return out
}

func TestDevMarkers(t *testing.T) {
	// Dev changes are marked whatever the scope.
	for _, runtimeOnly := range []bool{false, true} {
		out := render(t, devData(runtimeOnly))
		for format, want := range map[string]string{
			"text":     "test-tool 1.0.0 → 2.0.0 (dev)",
			"markdown": "`test-tool` <sub>dev</sub>",
			"json":     `"dev": true`,
			"sarif":    "test-tool 1.0.0 → 2.0.0 (upgraded, dev dependency)",
		} {
			if !strings.Contains(out[format], want) {
				t.Errorf("runtime only %v, %s: missing %q\n%s", runtimeOnly, format, want, out[format])
			}
		}
		// The runtime change is never marked.
		for format, bad := range map[string]string{
			"text":     "app-lib 1.0.0 → 2.0.0 (dev)",
			"markdown": "`app-lib` <sub>dev</sub>",
			"sarif":    "app-lib 1.0.0 → 2.0.0 (upgraded, dev",
		} {
			if strings.Contains(out[format], bad) {
				t.Errorf("runtime only %v, %s: runtime change marked dev", runtimeOnly, format)
			}
		}
		if strings.Count(out["json"], `"dev": true`) != 1 {
			t.Errorf("json: want exactly one dev change\n%s", out["json"])
		}
	}
}

func TestRuntimeOnlyNotes(t *testing.T) {
	out := render(t, devData(true))
	for format, wants := range map[string][]string{
		"text": {
			"      dev dependency: not counted toward the policy (vulnerability-scope: runtime)",
			"1 in dev dependencies, not counted toward the policy",
			"FAILED (--fail-on high --vulnerability-scope runtime): 1 problem",
		},
		"markdown": {
			"1 is in dev dependencies and not counted toward the policy.",
			"1 new vulnerability \\(dev, not counted\\)",
			"<sub>dev dependency: not counted toward the policy \\(vulnerability-scope: runtime\\)</sub>",
			"`--fail-on high --vulnerability-scope runtime`",
		},
		"json":  {`"vulnerability_scope": "runtime"`, `"dev_introduced_vulns": 1`},
		"sarif": {"introduces GHSA-dev (high): flaw (no fixed version yet). Not counted toward the policy: dev dependency"},
	} {
		for _, want := range wants {
			if !strings.Contains(out[format], want) {
				t.Errorf("%s: missing %q\n%s", format, want, out[format])
			}
		}
	}
	// Only the dev change carries the note.
	if n := strings.Count(out["text"], "not counted toward the policy (vulnerability-scope"); n != 1 {
		t.Errorf("text: %d notes, want 1", n)
	}
	if strings.Contains(out["sarif"], "GHSA-run (high): flaw (no fixed version yet). Not counted") {
		t.Error("sarif: the runtime vulnerability is marked not counted")
	}

	// With the default scope the dev vulnerability counts, so no report
	// says otherwise.
	out = render(t, devData(false))
	for format, s := range out {
		if strings.Contains(s, "not counted") || strings.Contains(s, "vulnerability-scope") || strings.Contains(s, "vulnerability_scope") {
			t.Errorf("%s: mentions the runtime scope when it is off\n%s", format, s)
		}
	}
	if !strings.Contains(out["text"], "1 in dev dependencies\n") || !strings.Contains(out["markdown"], "1 is in dev dependencies.") {
		t.Errorf("the dev count is missing:\n%s\n%s", out["text"], out["markdown"])
	}
}

func TestPolicyLabelScope(t *testing.T) {
	cases := []struct {
		d    Data
		want string
	}{
		{Data{Policy: "high"}, "--fail-on high"},
		{Data{Policy: "high", RuntimeOnly: true}, "--fail-on high --vulnerability-scope runtime"},
		{Data{Policy: "high", PolicyFile: ".depdelta.yml", RuntimeOnly: true, ScopeFile: ".depdelta.yml"}, "fail-on high in .depdelta.yml, vulnerability-scope runtime in .depdelta.yml"},
		{Data{Policy: "high", RuntimeOnly: true, ScopeFile: ".depdelta.yml"}, "--fail-on high, vulnerability-scope runtime in .depdelta.yml"},
	}
	for _, c := range cases {
		if got := PolicyLabel(c.d); got != c.want {
			t.Errorf("PolicyLabel = %q, want %q", got, c.want)
		}
	}
}
