package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

const sampleCommit = "0123456789abcdef0123456789abcdef01234567"

// sourcesSample has packages from outside the registry: a git commit, a
// URL written to break Markdown, a local archive, and an allowed source.
func sourcesSample() Data {
	hostile := "https://evil.example/x.tgz?a=[click](https://phish.example)<img src=x>@team"
	return Data{
		Result: &analyze.Result{
			VulnsChecked: true, MetadataChecked: true, CodeInspected: true,
			Files: []analyze.File{{Path: "package-lock.json", Format: lockfile.FormatNpm, Ecosystem: lockfile.Npm, Changes: []analyze.Change{
				{Name: "gitdep", Kind: diff.Changed, From: []string{"1.2.0"}, To: []string{sampleCommit},
					Sources: []string{"git+https://github.com/acme/gitdep.git#" + sampleCommit}, Host: "github.com",
					Flags: []analyze.Flag{analyze.FlagNonRegistry, analyze.FlagInstallScript}},
				{Name: "evil", Kind: diff.Added, To: []string{hostile}, Sources: []string{hostile}, Host: "evil.example",
					Flags: []analyze.Flag{analyze.FlagNonRegistry}},
				{Name: "vendored", Kind: diff.Added, To: []string{"file:vendor/vendored-2.0.0.tgz"}, Sources: []string{"file:vendor/vendored-2.0.0.tgz"},
					Flags: []analyze.Flag{analyze.FlagNonRegistry}},
				{Name: "ours", Kind: diff.Added, To: []string{sampleCommit}, Sources: []string{"git+https://github.com/our-org/ours.git#" + sampleCommit},
					Host: "github.com", SourcesAllowed: true},
			}}},
		},
		Violations: []string{"package-lock.json: gitdep is flagged non-registry", "package-lock.json: evil is flagged non-registry", "package-lock.json: vendored is flagged non-registry"},
		Policy:     "non-registry",
		Now:        now,
	}
}

func TestSourcesReports(t *testing.T) {
	var txt, md, js, sarif bytes.Buffer
	if err := Text(&txt, sourcesSample(), TextOptions{}); err != nil {
		t.Fatal(err)
	}
	golden(t, "sources.txt", txt.Bytes())
	if err := Markdown(&md, sourcesSample()); err != nil {
		t.Fatal(err)
	}
	golden(t, "sources.md", md.Bytes())
	if err := JSON(&js, sourcesSample()); err != nil {
		t.Fatal(err)
	}
	golden(t, "sources.json", js.Bytes())
	if err := SARIF(&sarif, sourcesSample()); err != nil {
		t.Fatal(err)
	}
	golden(t, "sources.sarif", sarif.Bytes())
	validateSARIF(t, sarif.Bytes())

	for name, out := range map[string]string{"text": txt.String(), "markdown": md.String()} {
		for _, want := range []string{"not the registry (host github.com)", "installed from a local archive: file:vendor/vendored-2.0.0.tgz", "source github.com allowed by config"} {
			if name == "markdown" {
				want = esc(want)
			}
			if !strings.Contains(out, want) {
				t.Errorf("%s report lacks %q:\n%s", name, want, out)
			}
		}
	}
	// The source comes from the pull request: in Markdown it must not
	// make a link, an image or a mention.
	for _, bad := range []string{"](https://phish", "<img", "@team", "https://evil"} {
		if strings.Contains(md.String(), bad) {
			t.Errorf("markdown holds %q unescaped:\n%s", bad, md.String())
		}
	}
	if !strings.Contains(sarif.String(), `"ruleId": "non-registry"`) || !strings.Contains(sarif.String(), `"NonRegistrySource"`) {
		t.Errorf("SARIF lacks the non-registry rule:\n%s", sarif.String())
	}
}

// Every flag has a SARIF rule, so none is silently left out of Code Scanning.
func TestEveryFlagHasASARIFRule(t *testing.T) {
	for _, f := range analyze.AllFlags {
		if _, ok := flagRules[f]; !ok && f != analyze.FlagVulnerable && f != analyze.FlagMajor {
			t.Errorf("flag %s has no SARIF rule", f)
		}
	}
}
