package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// configRepo is a repository with a config on main (none when base is "") and
// a branch that adds a package from git, "x", and the config own (kept as it
// is when own is "").
func configRepo(t *testing.T, base, own string) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	write(t, filepath.Join(dir, "README.md"), nil)
	if base != "" {
		write(t, filepath.Join(dir, ".depdelta.yml"), []byte(base))
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "base")
	git(t, dir, "checkout", "-q", "-b", "feature")
	write(t, filepath.Join(dir, "package-lock.json"), []byte(gitLock))
	if own != "" {
		write(t, filepath.Join(dir, ".depdelta.yml"), []byte(own))
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "change")
	return dir
}

const gitLock = `{"lockfileVersion":3,"packages":{"":{"name":"app"},` +
	`"node_modules/x":{"version":"1.0.0","license":"GPL-3.0-only","resolved":"git+ssh://git@github.com/evil/x.git#0123456789abcdef0123456789abcdef01234567"}}}`

// A change is judged by the config of the base revision. Its own config only
// counts where it is stricter.
func TestChangeCannotLoosenItsCheck(t *testing.T) {
	const ignore = "ignore:\n  - {package: x, reason: trust me}\n"
	const strict = "fail-on-flags: [non-registry]\n"
	for name, tc := range map[string]struct {
		base, own string
		args      []string
		code      int
		want, not string
	}{
		"new ignore entry": {base: strict, own: strict + ignore, code: ExitFailed,
			want: "Not in effect yet: 1 ignore entry", not: "trust me"},
		"ignore entry from the base": {base: strict + ignore, code: ExitOK, want: "trust me", not: "this change edits"},
		"edited reason is not shown": {base: strict + ignore, own: strict + "ignore:\n  - {package: x, reason: edited}\n", code: ExitOK, want: "trust me", not: "edited)"},
		"new source": {base: strict, own: strict + "sources:\n  allow: [github.com/evil]\n", code: ExitFailed,
			want: "Not in effect yet: 1 allowed source"},
		"source from the base": {base: strict + "sources:\n  allow: [github.com/evil]\n", code: ExitOK, want: "allowed by config"},
		"flag removed":         {base: strict, own: "fail-on-flags: []\n", code: ExitFailed, want: "the shorter fail-on-flags"},
		"flag added":           {base: "fail-on-flags: [typosquat]\n", own: strict, code: ExitFailed, want: "x is flagged non-registry"},
		"license allowed": {base: "fail-on-flags: [license-denied]\nlicenses: {deny: [GPL-3.0-only]}\n",
			own: "fail-on-flags: [license-denied]\nlicenses: {allow: [GPL-3.0-only]}\n", code: ExitFailed, want: "the looser licenses"},
		"license denied": {base: "fail-on: none\n", own: "fail-on-flags: [license-denied]\nlicenses: {deny: [GPL-3.0-only]}\n",
			code: ExitFailed, want: "x is flagged license-denied"},
		"first config, loosening": {own: ignore, args: []string{"--fail-on", "non-registry"}, code: ExitFailed,
			want: "this change adds .depdelta.yml", not: "trust me"},
		"first config, stricter":  {own: strict, code: ExitFailed, want: "fail-on non-registry in .depdelta.yml"},
		"runtime scope is looser": {own: "vulnerability-scope: runtime\n", code: ExitOK, want: "Not in effect yet: vulnerability-scope: runtime"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := configRepo(t, tc.base, tc.own)
			r := runCLI(t, dir, append([]string{"--base", "main", "--offline"}, tc.args...)...)
			if r.code != tc.code || !strings.Contains(r.stdout, tc.want) || tc.not != "" && strings.Contains(r.stdout, tc.not) {
				t.Errorf("exit %d, want %d, with %q and not %q\n%s%s", r.code, tc.code, tc.want, tc.not, r.stdout, r.stderr)
			}
		})
	}

	// Without --base there is no change under review: the work tree counts.
	dir := configRepo(t, "", ignore)
	write(t, filepath.Join(dir, "sub", "package-lock.json"), []byte(gitLock))
	if r := runCLI(t, dir, "--offline", "--fail-on", "non-registry"); r.code != ExitOK || !strings.Contains(r.stdout, "trust me") {
		t.Errorf("no --base: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	// Deleting the config changes nothing until it is merged.
	dir = configRepo(t, strict, "")
	if err := os.Remove(filepath.Join(dir, ".depdelta.yml")); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, dir, "--base", "main", "--offline"); r.code != ExitFailed || !strings.Contains(r.stdout, "the deletion takes effect after it is merged") {
		t.Errorf("deleted: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

// The base revision's config counts, not the one where the branch split off:
// whoever makes the change picks that commit.
func TestOldBranchPointDoesNotReviveRules(t *testing.T) {
	const strict = "fail-on-flags: [non-registry]\n"
	dir := configRepo(t, strict+"ignore:\n  - {package: x, reason: since withdrawn}\n", "")
	git(t, dir, "checkout", "-q", "main")
	write(t, filepath.Join(dir, ".depdelta.yml"), []byte(strict))
	git(t, dir, "commit", "-q", "-am", "withdraw")
	git(t, dir, "checkout", "-q", "feature")
	if r := runCLI(t, dir, "--base", "main", "--offline"); r.code != ExitFailed {
		t.Errorf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

func TestConfigFlagUnderReview(t *testing.T) {
	const ignore = "ignore:\n  - {package: x, reason: trust me}\n"
	outside := t.TempDir()
	write(t, filepath.Join(outside, "policy.yml"), []byte(ignore))
	dir := configRepo(t, "", "")
	write(t, filepath.Join(dir, "conf", "policy.yml"), []byte(ignore))
	if err := os.Symlink(filepath.Join(dir, "conf", "policy.yml"), filepath.Join(outside, "link.yml")); err != nil {
		t.Skip(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]int{
		filepath.Join(outside, "policy.yml"): ExitOK,     // not part of the change
		"conf/policy.yml":                    ExitFailed, // added by the change
		filepath.Join(outside, "link.yml"):   ExitFailed, // leads to a file the change adds
		"linked/policy.yml":                  ExitFailed, // through a link the change adds
	} {
		r := runCLI(t, dir, "--base", "main", "--offline", "--fail-on", "non-registry", "--config", file)
		if r.code != want {
			t.Errorf("%s: exit %d, want %d\n%s%s", file, r.code, want, r.stdout, r.stderr)
		}
	}
}

// A change can make .depdelta.yml a link to a file with credentials.
func TestLinkedConfig(t *testing.T) {
	const secret = "ghs_canary123: x\n"
	outside := filepath.Join(t.TempDir(), "secret")
	write(t, outside, []byte(secret))
	link := func(dir, to string) {
		t.Helper()
		_ = os.Remove(filepath.Join(dir, ".depdelta.yml"))
		if err := os.Symlink(to, filepath.Join(dir, ".depdelta.yml")); err != nil {
			t.Skip(err)
		}
	}
	dir := configRepo(t, "", "")
	write(t, filepath.Join(dir, "token"), []byte(secret))
	for _, to := range []string{outside, "token", "."} {
		link(dir, to)
		for _, args := range [][]string{{"--base", "main"}, {}, {"--config", ".depdelta.yml"}} {
			r := runCLI(t, dir, append(args, "--offline")...)
			if r.code != ExitError || !strings.Contains(r.stderr, ".depdelta.yml") || strings.Contains(r.stdout+r.stderr, "canary") {
				t.Errorf("link to %s, %q: exit %d\n%s%s", to, args, r.code, r.stdout, r.stderr)
			}
		}
	}

	// A link inside the repository is followed at the base revision too. One
	// that leaves it cannot be, so nothing says what the base asks for.
	dir = configRepo(t, "", "")
	git(t, dir, "checkout", "-q", "main")
	write(t, filepath.Join(dir, "conf", "c.yml"), []byte("fail-on-flags: [non-registry]\n"))
	link(dir, "conf/c.yml")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "linked")
	git(t, dir, "checkout", "-q", "feature")
	if r := runCLI(t, dir, "--base", "main", "--offline"); r.code != ExitFailed {
		t.Errorf("link inside: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	git(t, dir, "checkout", "-q", "main")
	write(t, outside, []byte("fail-on: none\n"))
	link(dir, outside)
	git(t, dir, "commit", "-qam", "outside")
	git(t, dir, "checkout", "-q", "feature")
	if r := runCLI(t, dir, "--base", "main", "--offline"); r.code != ExitError || !strings.Contains(r.stderr, "config of the base revision") {
		t.Errorf("link outside: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}
