package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// configDir holds a pnpm change that brings in lodash 4.17.21, which the
// fake OSV server says has GHSA-test (high); deps.dev says every package is MIT.
func configDir(t *testing.T, cfg string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "old", "pnpm-lock.yaml"), fixture(t, "pnpm-v9/old/pnpm-lock.yaml"))
	write(t, filepath.Join(dir, "new", "pnpm-lock.yaml"), fixture(t, "pnpm-v9/new/pnpm-lock.yaml"))
	if cfg != "" {
		write(t, filepath.Join(dir, ".depdelta.yml"), []byte(cfg))
	}
	return dir
}

func TestConfigFile(t *testing.T) {
	// runCLI's clock says 2026-12-13.
	cases := []struct {
		name   string
		config string
		args   []string
		code   int
		want   []string
		reject []string
	}{
		{name: "no config passes", code: ExitOK},
		{name: "fail-on from the file", config: "fail-on: high\n", code: ExitFailed,
			want: []string{"FAILED (fail-on high in .depdelta.yml)", "lodash 4.17.21 introduces GHSA-test"}},
		{name: "the --fail-on flag wins", config: "fail-on: high\n", args: []string{"--fail-on", "none"}, code: ExitOK,
			reject: []string{"FAILED"}},
		{name: "flag replaces fail-on-flags too", config: "fail-on: low\nfail-on-flags: [major]\n", args: []string{"--fail-on", "critical"}, code: ExitOK},
		{name: "flag replaces a flag that is present", config: "fail-on-flags: [license-denied]\nlicenses:\n  deny: [MIT]\n",
			args: []string{"--fail-on", "critical"}, code: ExitOK,
			want: []string{"license MIT is not allowed by the repository config"}, reject: []string{"FAILED"}},
		{name: "ignored vulnerability", code: ExitOK,
			config: "fail-on: high\nignore:\n  - id: GHSA-test\n    reason: not reachable from our code\n    expires: 2026-12-13\n",
			want:   []string{"ignored by config: 1 finding", "lodash 4.17.21: GHSA-test: not reachable from our code (until 2026-12-13)", "vulnerabilities: none introduced"},
			reject: []string{"HIGH GHSA-test"}},
		{name: "ignored package", code: ExitOK,
			config: "fail-on: high\nignore:\n  - package: lodash\n    ecosystem: npm\n    reason: patched in our fork\n",
			want:   []string{"ignored by config: 1 finding", "patched in our fork"}},
		{name: "expired ignore entry", code: ExitFailed,
			config: "fail-on: high\nignore:\n  - id: GHSA-test\n    reason: waiting for a fix\n    expires: 2026-12-12\n",
			want:   []string{".depdelta.yml:3: ignore entry for GHSA-test expired on 2026-12-12 and no longer applies", "HIGH GHSA-test", "FAILED"},
			reject: []string{"ignored by config"}},
		{name: "denied license", code: ExitFailed,
			config: "fail-on-flags: [license-denied]\nlicenses:\n  deny: [MIT]\n",
			want:   []string{"license MIT is not allowed by the repository config", "FAILED (fail-on license-denied in .depdelta.yml)"}},
		{name: "license outside the allow list is reported", code: ExitOK,
			config: "licenses:\n  allow: [Apache-2.0]\n",
			want:   []string{"flags: 5 license-denied"}},
		{name: "allowed license", code: ExitOK,
			config: "fail-on-flags: [license-denied]\nlicenses:\n  allow: [MIT]\n",
			reject: []string{"license-denied"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := configDir(t, c.config)
			args := append([]string{"old/pnpm-lock.yaml", "new/pnpm-lock.yaml", "--no-inspect"}, fakeAPIs(t)...)
			r := runCLI(t, dir, append(args, c.args...)...)
			if r.code != c.code {
				t.Fatalf("exit %d, want %d\n%s%s", r.code, c.code, r.stdout, r.stderr)
			}
			for _, w := range c.want {
				if !strings.Contains(r.stdout, w) {
					t.Errorf("missing %q in:\n%s", w, r.stdout)
				}
			}
			for _, bad := range c.reject {
				if strings.Contains(r.stdout, bad) {
					t.Errorf("unexpected %q in:\n%s", bad, r.stdout)
				}
			}
		})
	}
}

func TestConfigReportsAndPaths(t *testing.T) {
	dir := configDir(t, "")
	write(t, filepath.Join(dir, "conf", "strict.yml"), []byte("fail-on: high\nignore:\n  - id: GHSA-test\n    reason: accepted risk\n"))
	args := append([]string{"old/pnpm-lock.yaml", "new/pnpm-lock.yaml", "--no-inspect", "--config", "conf/strict.yml", "--format", "json"}, fakeAPIs(t)...)
	r := runCLI(t, dir, args...)
	if r.code != ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	var out struct {
		Summary struct {
			Ignored int `json:"ignored_findings"`
		} `json:"summary"`
		Ignored []struct {
			Package string   `json:"package"`
			Vulns   []string `json:"vulns"`
			Reason  string   `json:"reason"`
		} `json:"ignored"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatal(err)
	}
	if out.Summary.Ignored != 1 || len(out.Ignored) != 1 || out.Ignored[0].Package != "lodash" || out.Ignored[0].Reason != "accepted risk" {
		t.Errorf("json = %+v", out)
	}

	r = runCLI(t, dir, append([]string{"old/pnpm-lock.yaml", "new/pnpm-lock.yaml", "--no-inspect", "--config", "conf/strict.yml", "-f", "markdown"}, fakeAPIs(t)...)...)
	if r.code != ExitOK || !strings.Contains(r.stdout, "**Ignored by config:** 1 finding.") || !strings.Contains(r.stdout, "accepted risk") {
		t.Errorf("markdown: exit %d\n%s", r.code, r.stdout)
	}
}

func TestConfigFromRepositoryRoot(t *testing.T) {
	dir := newRepo(t)
	write(t, filepath.Join(dir, ".depdelta.yaml"), []byte("fail-on: high\n"))
	// From a subdirectory, the file at the root still applies, and the
	// offline run cannot meet its severity gate.
	r := runCLI(t, filepath.Join(dir, "web"), "--base", "main", "--offline")
	if r.code != ExitError || !strings.Contains(r.stderr, "fail-on in ../.depdelta.yaml (override with --fail-on): a severity needs vulnerability checks") {
		t.Errorf("exit %d: %s", r.code, r.stderr)
	}
	if r := runCLI(t, filepath.Join(dir, "web"), "--base", "main", "--offline", "--fail-on", "none"); r.code != ExitOK {
		t.Errorf("--fail-on none should override: exit %d: %s", r.code, r.stderr)
	}
}

func TestConfigErrors(t *testing.T) {
	cases := []struct{ config, args, want string }{
		{"fail-on: high\nfailon-flags: [typosquat]\n", "", `.depdelta.yml:2: unknown key "failon-flags" in the top level`},
		{"ignore:\n  - id: GHSA-test\n", "", ".depdelta.yml:2: the ignore entry for GHSA-test needs a reason"},
		{"", "--config missing.yml", "missing.yml"},
	}
	for _, c := range cases {
		dir := configDir(t, c.config)
		args := append([]string{"old/pnpm-lock.yaml", "new/pnpm-lock.yaml", "--offline"}, strings.Fields(c.args)...)
		r := runCLI(t, dir, args...)
		if r.code != ExitError || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%q %s: exit %d, stderr %q; want %q", c.config, c.args, r.code, r.stderr, c.want)
		}
	}
	// Both spellings at once is ambiguous.
	dir := configDir(t, "fail-on: low\n")
	if err := os.WriteFile(filepath.Join(dir, ".depdelta.yaml"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, dir, "old/pnpm-lock.yaml", "new/pnpm-lock.yaml", "--offline"); r.code != ExitError || !strings.Contains(r.stderr, "keep one") {
		t.Errorf("both files: exit %d, %s", r.code, r.stderr)
	}
}

func TestConfigEditedByTheChange(t *testing.T) {
	dir := newRepo(t)
	git(t, dir, "checkout", "-q", "main")
	write(t, filepath.Join(dir, ".depdelta.yml"), []byte("fail-on-flags: [non-registry]\n"))
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "policy")
	git(t, dir, "checkout", "-q", "feature")
	git(t, dir, "merge", "-q", "--no-edit", "main")

	// The work tree's edit is reported, and does not switch the flag off.
	write(t, filepath.Join(dir, ".depdelta.yml"), []byte("fail-on-flags: []\n"))
	r := runCLI(t, dir, "--base", "main", "--offline")
	if r.code != ExitFailed || !strings.Contains(r.stdout, "this change edits .depdelta.yml. New rules that loosen the check take effect only after they are merged") ||
		!strings.Contains(r.stdout, "Not in effect yet: the shorter fail-on-flags") {
		t.Errorf("edit: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	// Deleting it is reported too.
	if err := os.Remove(filepath.Join(dir, ".depdelta.yml")); err != nil {
		t.Fatal(err)
	}
	r = runCLI(t, dir, "--base", "main", "--offline", "-f", "markdown")
	if i := strings.Index(r.stdout, "**Policy changed:** this change deletes .depdelta.yml"); i < 0 || i > strings.Index(r.stdout, "####") {
		t.Errorf("delete: exit %d\n%s", r.code, r.stdout)
	}
	// Unchanged: no note.
	git(t, dir, "checkout", "-q", "--", ".depdelta.yml")
	r = runCLI(t, dir, "--base", "main", "--offline", "-f", "json")
	if strings.Contains(r.stdout, "this change") || r.code != ExitFailed {
		t.Errorf("unchanged: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
}

func TestConfigSymlinkIsNotAnEdit(t *testing.T) {
	dir := newRepo(t)
	write(t, filepath.Join(dir, "conf", "depdelta.yml"), []byte("fail-on-flags: []\n"))
	if err := os.Symlink("conf/depdelta.yml", filepath.Join(dir, ".depdelta.yml")); err != nil {
		t.Skip(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "linked config")
	write(t, filepath.Join(dir, "requirements.txt"), []byte("idna==3.6\n"))
	r := runCLI(t, dir, "--base", "HEAD", "--offline")
	if strings.Contains(r.stdout, "this change") {
		t.Errorf("unchanged link reported as an edit:\n%s", r.stdout)
	}
	// Editing the target is an edit.
	write(t, filepath.Join(dir, "conf", "depdelta.yml"), []byte("fail-on-flags: [major]\n"))
	r = runCLI(t, dir, "--base", "HEAD", "--offline")
	if !strings.Contains(r.stdout, "this change edits .depdelta.yml") {
		t.Errorf("target edit not reported:\n%s", r.stdout)
	}
}

func TestLicenseDeniedNeedsAPolicy(t *testing.T) {
	dir := newRepo(t)
	r := runCLI(t, dir, "--base", "main", "--offline", "--fail-on", "license-denied")
	if r.code != ExitError || !strings.Contains(r.stderr, "license-denied needs a licenses section") {
		t.Errorf("exit %d: %s", r.code, r.stderr)
	}
}

// Non-registry sources fail a run that lists the flag, unless the sources
// section allows them; allowed ones are still listed. (The fixture's link
// to ../outside resolves to outside/, next to new/, so it counts as this
// project's own code here.)
func TestConfigSources(t *testing.T) {
	cases := []struct {
		name   string
		config string
		code   int
		want   []string
		reject []string
	}{
		{name: "flagged and failing", config: "fail-on-flags: [non-registry]\n", code: ExitFailed,
			want: []string{"gitdep 0123456789abcdef0123456789abcdef01234567", "not the registry (host github.com)", "flags: 7 non-registry", "FAILED (fail-on non-registry in .depdelta.yml): 7 problems"}},
		{name: "partly allowed", config: "fail-on-flags: [non-registry]\nsources:\n  allow: [github.com/acme, cdn.example.com, \"file:vendor\"]\n", code: ExitFailed,
			want:   []string{"(source github.com allowed by config)", "flags: 4 non-registry", "mimic is flagged non-registry", "swapped is flagged non-registry", "ghpkg is flagged non-registry", "private is flagged non-registry"},
			reject: []string{"gitdep is flagged", "tarball is flagged", "vendored is flagged"}},
		{name: "not in the policy", config: "", code: ExitOK, want: []string{"flags: 7 non-registry"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, filepath.Join(dir, "old", "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"}}}`))
			write(t, filepath.Join(dir, "new", "package-lock.json"), fixture(t, "sources/npm/package-lock.json"))
			if c.config != "" {
				write(t, filepath.Join(dir, ".depdelta.yml"), []byte(c.config))
			}
			r := runCLI(t, dir, "old/package-lock.json", "new/package-lock.json", "--offline")
			if r.code != c.code {
				t.Fatalf("exit %d, want %d\n%s%s", r.code, c.code, r.stdout, r.stderr)
			}
			for _, w := range c.want {
				if !strings.Contains(r.stdout, w) {
					t.Errorf("missing %q in:\n%s", w, r.stdout)
				}
			}
			for _, bad := range c.reject {
				if strings.Contains(r.stdout, bad) {
					t.Errorf("unexpected %q in:\n%s", bad, r.stdout)
				}
			}
		})
	}
}
