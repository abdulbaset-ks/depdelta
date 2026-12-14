package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// scopeDir holds a package-lock.json change that adds lodash 4.17.21
// (GHSA-test, high, on the fake OSV server). lodash carries extra, the
// JSON fields after its version: "dev": true makes it dev-only.
func scopeDir(t *testing.T, extra, cfg string) string {
	t.Helper()
	dir := t.TempDir()
	old := `{"lockfileVersion":3,"packages":{"":{"dependencies":{"left-pad":"1.3.0"}},
		"node_modules/left-pad":{"version":"1.3.0"}}}`
	cur := `{"lockfileVersion":3,"packages":{"":{"dependencies":{"left-pad":"1.3.0"},"devDependencies":{"lodash":"4.17.21"}},
		"node_modules/left-pad":{"version":"1.3.0"},
		"node_modules/lodash":{"version":"4.17.21"` + extra + `}}}`
	write(t, filepath.Join(dir, "old", "package-lock.json"), []byte(old))
	write(t, filepath.Join(dir, "new", "package-lock.json"), []byte(cur))
	if cfg != "" {
		write(t, filepath.Join(dir, ".depdelta.yml"), []byte(cfg))
	}
	return dir
}

func TestVulnerabilityScope(t *testing.T) {
	const devOnly = `,"dev":true`
	cases := []struct {
		name          string
		extra, config string
		args          []string
		code          int
		want, reject  []string
	}{
		{name: "dev vulnerabilities count by default", extra: devOnly, args: []string{"--fail-on", "high"}, code: ExitFailed,
			want:   []string{"+ lodash 4.17.21 (dev)", "1 in dev dependencies\n", "FAILED (--fail-on high)"},
			reject: []string{"not counted"}},
		{name: "runtime scope leaves them out", extra: devOnly, args: []string{"--fail-on", "high", "--vulnerability-scope", "runtime"}, code: ExitOK,
			want: []string{"+ lodash 4.17.21 (dev)", "HIGH GHSA-test", "dev dependency: not counted toward the policy (vulnerability-scope: runtime)",
				"1 in dev dependencies, not counted toward the policy"},
			reject: []string{"FAILED"}},
		{name: "runtime scope still fails runtime packages", args: []string{"--fail-on", "high", "--vulnerability-scope", "runtime"}, code: ExitFailed,
			want:   []string{"FAILED (--fail-on high --vulnerability-scope runtime)", "lodash 4.17.21 introduces GHSA-test"},
			reject: []string{"(dev)", "not counted"}},
		// npm writes devOptional for a package an optional runtime
		// dependency needs too: it is not dev-only.
		{name: "devOptional is runtime", extra: `,"devOptional":true`, args: []string{"--fail-on", "high", "--vulnerability-scope", "runtime"}, code: ExitFailed,
			reject: []string{"(dev)"}},
		{name: "flags still fail dev packages", extra: devOnly + `,"hasInstallScript":true`,
			args: []string{"--fail-on", "high,install-script", "--vulnerability-scope", "runtime"}, code: ExitFailed,
			want: []string{"lodash is flagged install-script"}, reject: []string{"introduces GHSA-test"}},
		{name: "scope from the config file", extra: devOnly, config: "fail-on: high\nvulnerability-scope: runtime\n", code: ExitOK,
			want: []string{"not counted toward the policy"}, reject: []string{"FAILED"}},
		{name: "the flag overrides the config scope", extra: devOnly, config: "fail-on: high\nvulnerability-scope: runtime\n",
			args: []string{"--vulnerability-scope", "all"}, code: ExitFailed,
			want: []string{"FAILED (fail-on high in .depdelta.yml)"}, reject: []string{"not counted"}},
		{name: "config scope applies to a --fail-on flag", extra: devOnly, config: "vulnerability-scope: runtime\n",
			args: []string{"--fail-on", "high"}, code: ExitOK,
			want: []string{"not counted toward the policy"}},
		{name: "config scope is named when it fails", config: "fail-on: high\nvulnerability-scope: runtime\n", code: ExitFailed,
			want: []string{"FAILED (fail-on high in .depdelta.yml, vulnerability-scope runtime in .depdelta.yml)"}},
		{name: "scope without a severity changes nothing", extra: devOnly, args: []string{"--vulnerability-scope", "runtime"}, code: ExitOK,
			want: []string{"(dev)"}, reject: []string{"not counted"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := scopeDir(t, c.extra, c.config)
			args := append([]string{"old/package-lock.json", "new/package-lock.json", "--no-inspect"}, fakeAPIs(t)...)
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

func TestVulnerabilityScopeOutputs(t *testing.T) {
	dir := scopeDir(t, `,"dev":true`, "")
	api := fakeAPIs(t)
	base := append([]string{"old/package-lock.json", "new/package-lock.json", "--no-inspect", "--fail-on", "high", "--vulnerability-scope", "runtime"}, api...)
	r := runCLI(t, dir, append(base, "--format", "json")...)
	if r.code != ExitOK || !strings.Contains(r.stdout, `"dev": true`) || !strings.Contains(r.stdout, `"vulnerability_scope": "runtime"`) ||
		!strings.Contains(r.stdout, `"failed": false`) {
		t.Errorf("json: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = runCLI(t, dir, append(base, "--format", "sarif")...)
	if r.code != ExitOK || !strings.Contains(r.stdout, "lodash 4.17.21 (added, dev dependency) introduces GHSA-test") ||
		!strings.Contains(r.stdout, `"dev": true`) {
		t.Errorf("sarif: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

func TestVulnerabilityScopeErrors(t *testing.T) {
	dir := scopeDir(t, "", "")
	r := runCLI(t, dir, "old/package-lock.json", "new/package-lock.json", "--offline", "--vulnerability-scope", "dev")
	if r.code != ExitError || !strings.Contains(r.stderr, `--vulnerability-scope: unknown vulnerability scope "dev" (use all or runtime)`) {
		t.Errorf("exit %d: %s", r.code, r.stderr)
	}
	dir = scopeDir(t, "", "vulnerability-scope: dev-only\n")
	r = runCLI(t, dir, "old/package-lock.json", "new/package-lock.json", "--offline")
	if r.code != ExitError || !strings.Contains(r.stderr, `.depdelta.yml:1: vulnerability-scope: unknown value "dev-only"`) {
		t.Errorf("exit %d: %s", r.code, r.stderr)
	}
}
