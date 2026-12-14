package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/inspect"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
	"github.com/abdulbaset-ks/depdelta/internal/typo"
	"github.com/abdulbaset-ks/depdelta/internal/version"
)

var update = flag.Bool("update", false, "rewrite golden files")

var now = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

func sample() Data {
	published := now.Add(-26 * time.Hour)
	vuln := func(id string, sev osv.Severity, summary string, fixed ...string) analyze.Vuln {
		return analyze.Vuln{Vuln: osv.Vuln{ID: id, Severity: sev, Summary: summary, Fixed: fixed, URL: "https://osv.dev/vulnerability/" + id}, Versions: []string{"x"}}
	}
	// withRemedy adds the fix suggestion that analyze computes.
	withRemedy := func(v analyze.Vuln, r analyze.Remedy) analyze.Vuln {
		v.Fix = r.Version
		v.Remedy = &r
		return v
	}
	// pkgFix is the package-level remedy that analyze derives from them.
	pkgFix := func(vs ...analyze.Vuln) *analyze.PackageFix {
		pf := &analyze.PackageFix{Remedy: *vs[0].Remedy}
		for _, v := range vs {
			if v.Fix != "" {
				pf.Fixes = append(pf.Fixes, v.ID)
			} else {
				pf.Unfixed = append(pf.Unfixed, v.ID)
			}
		}
		return pf
	}
	expressVuln := withRemedy(vuln("GHSA-rv95-896h-c2vc", osv.Moderate, "Express.js Open Redirect in malformed URLs", "4.19.2", "5.0.0-beta.3"),
		analyze.Remedy{Version: "4.19.2", Command: "npm install express@4.19.2"})
	qsVuln := withRemedy(vuln("GHSA-hrpp-h998-j3pp", osv.High, "qs vulnerable to Prototype Pollution", "6.10.3"),
		analyze.Remedy{Version: "6.10.3", Command: "npm update qs", Transitive: true,
			Hint: `if the packages that depend on it do not allow 6.10.3 yet, add an "overrides" entry for qs to package.json`})
	netVuln := withRemedy(vuln("GO-2025-0001", osv.Unknown, ""), analyze.Remedy{Hint: "no fixed version yet"})
	return Data{
		Result: &analyze.Result{
			VulnsChecked:    true,
			MetadataChecked: true,
			CodeInspected:   true,
			Files: []analyze.File{
				{
					Path: "web/package-lock.json", Format: lockfile.FormatNpm, Ecosystem: lockfile.Npm,
					Warnings: []string{"skipped 1 package not installed from the registry (git, file or URL)"},
					Changes: []analyze.Change{
						{Name: "esbuild", Kind: diff.Added, To: []string{"0.19.0"}, License: "MIT", Flags: []analyze.Flag{analyze.FlagInstallScript}},
						{Name: "express", Kind: diff.Added, To: []string{"4.17.1"}, License: "MIT",
							Introduced: []analyze.Vuln{expressVuln}, Remedy: pkgFix(expressVuln),
							Flags: []analyze.Flag{analyze.FlagVulnerable}},
						{Name: "left-pad", Kind: diff.Upgraded, From: []string{"1.3.0"}, To: []string{"2.0.0"}, License: "WTFPL", PreviousLicense: "MIT", PublishedAt: &published,
							Flags: []analyze.Flag{analyze.FlagRecent, analyze.FlagLicenseChanged, analyze.FlagMajor}},
						{Name: "lodash", Kind: diff.Upgraded, From: []string{"4.17.20"}, To: []string{"4.17.21"}, License: "MIT",
							Resolved: []analyze.Vuln{vuln("GHSA-35jh-r3h4-6jhm", osv.High, "Command Injection in lodash")}},
						{Name: "lodahs", Kind: diff.Added, To: []string{"1.0.0"},
							Typosquat: &typo.Match{Target: "lodash", How: "swaps two letters"},
							Flags:     []analyze.Flag{analyze.FlagTyposquat}},
						{Name: "@scope/ui-kit", Kind: diff.Upgraded, From: []string{"2.4.1"}, To: []string{"2.4.2"}, License: "MIT",
							Publisher: "new-account", PreviousPublisher: "GitHub Actions",
							Inspection: &analyze.Inspection{Level: inspect.Malicious,
								Reasons: []string{"collects system or environment details at install time and sends them out"},
								Findings: []inspect.Finding{
									{Rule: inspect.RuleInstallHook, File: "package.json", Snippet: "postinstall: node setup.js", InstallTime: true},
									{Rule: inspect.RuleEnvHarvest, File: "setup.js", Line: 7, Snippet: "const d = JSON.stringify(process.env) // `|` @team", InstallTime: true},
								}},
							Flags: []analyze.Flag{analyze.FlagMalicious, analyze.FlagProvenanceLost, analyze.FlagNewPublisher}},
						{Name: "minimist", Kind: diff.Removed, From: []string{"1.2.5"}},
						{Name: "vitest", Kind: diff.Upgraded, From: []string{"1.6.0"}, To: []string{"1.6.1"}, License: "MIT", Dev: true,
							Introduced: []analyze.Vuln{vuln("GHSA-9crc-q9x8-hgqq", osv.Critical, "Vitest allows Remote Code Execution when accessing a malicious website while Vitest API server is listening", "1.6.1")},
							Flags:      []analyze.Flag{analyze.FlagVulnerable}},
						{Name: "qs", Kind: diff.Downgraded, From: []string{"6.11.0"}, To: []string{"6.10.0"}, License: "BSD-3-Clause",
							Remaining: []analyze.Vuln{qsVuln}, Remedy: pkgFix(qsVuln)},
					},
				},
				{Path: "go.mod", Format: lockfile.FormatGoMod, Ecosystem: lockfile.Go, Changes: []analyze.Change{
					{Name: "golang.org/x/net", Kind: diff.Upgraded, From: []string{"v0.17.0"}, To: []string{"v0.33.0"}, License: "BSD-3-Clause",
						Introduced: []analyze.Vuln{netVuln}, Remedy: pkgFix(netVuln), Flags: []analyze.Flag{analyze.FlagVulnerable}},
				}},
			},
		},
		Violations: []string{"go.mod: golang.org/x/net v0.33.0 introduces GO-2025-0001 (unknown)"},
		Policy:     "high",
		MinAge:     7 * 24 * time.Hour,
		Now:        now,
		// vitest's critical vulnerability is in a dev dependency, so it
		// does not count.
		RuntimeOnly: true,
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/report -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from golden file; run with -update and review.\n--- got ---\n%s", name, got)
	}
}

func TestMain(m *testing.M) {
	version.Version = "v0.0.0-test"
	os.Exit(m.Run())
}

func TestText(t *testing.T) {
	var buf bytes.Buffer
	if err := Text(&buf, sample(), TextOptions{}); err != nil {
		t.Fatal(err)
	}
	golden(t, "sample.txt", buf.Bytes())
	buf.Reset()
	if err := Text(&buf, sample(), TextOptions{Verbose: true, Color: true}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "\x1b[31m") || !strings.Contains(out, "still affected: GHSA-hrpp-h998-j3pp high") ||
		!strings.Contains(out, "fix: upgrade to 6.10.3, a transitive dependency: npm update qs") {
		t.Errorf("verbose colored output missing parts:\n%s", out)
	}
}

func TestMarkdown(t *testing.T) {
	var buf bytes.Buffer
	if err := Markdown(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	golden(t, "sample.md", buf.Bytes())
	if !strings.HasPrefix(buf.String(), Marker+"\n") {
		t.Error("report must start with the marker")
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	golden(t, "sample.json", buf.Bytes())
	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["failed"] != true || parsed["schema_version"].(float64) != 1 {
		t.Errorf("unexpected JSON header: %v", parsed)
	}
}

func TestEmpty(t *testing.T) {
	d := Data{Result: &analyze.Result{VulnsChecked: true}, Now: now}
	var txt, md, js bytes.Buffer
	if err := Text(&txt, d, TextOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := Markdown(&md, d); err != nil {
		t.Fatal(err)
	}
	if err := JSON(&js, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(txt.String(), "No lockfile changes found.") || !strings.Contains(md.String(), "No lockfile changes found.") {
		t.Errorf("empty reports:\n%s\n%s", txt.String(), md.String())
	}
	if !strings.Contains(js.String(), `"files": []`) || !strings.Contains(js.String(), `"violations": []`) {
		t.Errorf("empty JSON should use [] not null:\n%s", js.String())
	}
}

func TestEscape(t *testing.T) {
	evil := "Hi @team <img src=x onerror=alert(1)> [click](http://evil) | `x` **bold**\nnext https://evil.example www.evil.example"
	got := esc(evil)
	for _, bad := range []string{"@team", "<", ">", "](", "`x`", "**", "\n", "://", "www."} {
		if strings.Contains(got, bad) {
			t.Errorf("esc left %q in %q", bad, got)
		}
	}
	if strings.Count(got, "|") != strings.Count(got, "\\|") {
		t.Errorf("esc left an unescaped pipe in %q", got)
	}
	if code("a`b|c") != "`a'b/c`" {
		t.Errorf("code() = %s", code("a`b|c"))
	}
}

func TestMarkdownSizeLimit(t *testing.T) {
	var changes []analyze.Change
	for i := 0; i < 5000; i++ {
		changes = append(changes, analyze.Change{
			Name: fmt.Sprintf("package-with-a-long-name-%04d", i), Kind: diff.Added, To: []string{"1.0.0"}, License: "MIT",
			Flags: []analyze.Flag{analyze.FlagInstallScript},
		})
	}
	d := Data{Result: &analyze.Result{VulnsChecked: true, Files: []analyze.File{{Path: "package-lock.json", Ecosystem: lockfile.Npm, Changes: changes}}}, Now: now}
	var buf bytes.Buffer
	if err := Markdown(&buf, d); err != nil {
		t.Fatal(err)
	}
	if buf.Len() > maxMarkdown {
		t.Errorf("markdown is %d bytes, limit %d", buf.Len(), maxMarkdown)
	}
	if !strings.Contains(buf.String(), "more*") {
		t.Error("truncated report should say how many rows were left out")
	}
}

func TestPlural(t *testing.T) {
	for _, c := range []struct {
		n    int
		word string
		want string
	}{{1, "day", "1 day"}, {5, "day", "5 days"}, {2, "vulnerability", "2 vulnerabilities"}, {3, "key", "3 keys"}, {2, "change", "2 changes"}} {
		if got := plural(c.n, c.word); got != c.want {
			t.Errorf("plural(%d, %q) = %q, want %q", c.n, c.word, got, c.want)
		}
	}
}

func TestFixNotes(t *testing.T) {
	cases := []struct {
		name          string
		v             analyze.Vuln
		fixed, remedy string
	}{
		{"direct", analyze.Vuln{Fix: "1.2.3", Remedy: &analyze.Remedy{Version: "1.2.3", Command: "npm install a@1.2.3"}, Vuln: osv.Vuln{Fixed: []string{"1.2.3"}}},
			"fixed in 1.2.3", "fix: upgrade to 1.2.3: npm install a@1.2.3"},
		{"transitive without a command", analyze.Vuln{Fix: "1.2.3", Remedy: &analyze.Remedy{Version: "1.2.3", Transitive: true, Hint: "add a resolution"}, Vuln: osv.Vuln{Fixed: []string{"1.2.3"}}},
			"fixed in 1.2.3", "fix: upgrade to 1.2.3 (transitive dependency)"},
		{"no fix at all", analyze.Vuln{Remedy: &analyze.Remedy{Hint: "no fixed version yet"}},
			"no fixed version yet", ""},
		{"only older versions fixed", analyze.Vuln{Remedy: &analyze.Remedy{Hint: "no fixed version yet"}, Vuln: osv.Vuln{Fixed: []string{"1.0.5"}}},
			"no newer fixed version yet (fixed only in 1.0.5)", ""},
		{"resolved, no remedy", analyze.Vuln{Vuln: osv.Vuln{Fixed: []string{"1.0.5", "2.0.1"}}},
			"fixed in 1.0.5, 2.0.1", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := fixedNote(c.v); got != c.fixed {
				t.Errorf("fixedNote = %q, want %q", got, c.fixed)
			}
			if got := remedyNote(c.v); got != c.remedy {
				t.Errorf("remedyNote = %q, want %q", got, c.remedy)
			}
		})
	}
}
