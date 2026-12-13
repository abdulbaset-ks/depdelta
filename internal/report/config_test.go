package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// configSample is a result shaped by a repository config: a denied license,
// suppressed findings and an expired ignore entry.
func configSample() Data {
	return Data{
		Result: &analyze.Result{
			VulnsChecked: true, MetadataChecked: true, CodeInspected: true,
			Files: []analyze.File{{Path: "package-lock.json", Format: lockfile.FormatNpm, Ecosystem: lockfile.Npm, Changes: []analyze.Change{
				{Name: "gpl-thing", Kind: diff.Added, To: []string{"1.0.0"}, License: "GPL-3.0-only", Flags: []analyze.Flag{analyze.FlagLicenseDenied}},
				{Name: "lodash", Kind: diff.Upgraded, From: []string{"4.17.20"}, To: []string{"4.17.21"}, License: "MIT"},
				{Name: "esbuild", Kind: diff.Added, To: []string{"0.19.0"}, License: "MIT"},
			}}},
			Notes: []string{".depdelta.yml:12: ignore entry for GHSA-old expired on 2026-12-01 and no longer applies (reason was: waiting for a fix)"},
			Ignored: []analyze.Ignored{
				{Path: "package-lock.json", Package: "lodash", Versions: []string{"4.17.21"}, Vulns: []string{"GHSA-35jh-r3h4-6jhm"}, Reason: "only used at build time, never on *user* input", Expires: "2027-01-31"},
				{Path: "package-lock.json", Package: "esbuild", Versions: []string{"0.19.0"}, Flags: []analyze.Flag{analyze.FlagInstallScript, analyze.FlagRecent}, Reason: "downloads its own binary; reviewed"},
			},
		},
		Violations: []string{"package-lock.json: gpl-thing is flagged license-denied"},
		Policy:     "high,license-denied",
		Now:        now,
	}
}

func TestConfigReports(t *testing.T) {
	var txt, md, js bytes.Buffer
	if err := Text(&txt, configSample(), TextOptions{}); err != nil {
		t.Fatal(err)
	}
	golden(t, "config.txt", txt.Bytes())
	if err := Markdown(&md, configSample()); err != nil {
		t.Fatal(err)
	}
	golden(t, "config.md", md.Bytes())
	if err := JSON(&js, configSample()); err != nil {
		t.Fatal(err)
	}
	golden(t, "config.json", js.Bytes())
	for name, out := range map[string]string{"text": txt.String(), "markdown": md.String()} {
		for _, want := range []string{"Ignored by config", "3 findings", "GHSA-35jh-r3h4-6jhm", "downloads its own binary", "2027-01-31", "expired on 2026-12-01", "license GPL-3.0-only is not allowed"} {
			if !strings.Contains(strings.ToLower(out), strings.ToLower(want)) {
				t.Errorf("%s report lacks %q:\n%s", name, want, out)
			}
		}
	}
	if !strings.Contains(js.String(), `"ignored_findings": 3`) {
		t.Errorf("JSON summary lacks the ignored count:\n%s", js.String())
	}
}
