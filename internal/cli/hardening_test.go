package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
)

const cleanManifest = `{"name":"ok","version":"1.0.0"}`

// A version that could not be inspected is named with its reason, fails the
// code gates, and can be excused in the config like any other finding.
func TestNotInspected(t *testing.T) {
	url := auditRegistry(t, map[string][]byte{
		"ok/1.0.0":     auditTgz(t, entry{name: "package/package.json", body: cleanManifest}),
		"broken/1.0.0": []byte("not a gzip file"),
	})
	entries := `"node_modules/ok":{"version":"1.0.0"},"node_modules/broken":{"version":"1.0.0"},"node_modules/gone":{"version":"2.0.0"}`
	r := auditRun(t, url, entries, "--format", "json")
	var out struct{ Files []analyze.File }
	if err := json.Unmarshal([]byte(strings.ReplaceAll(r.stdout, `"level"`, `"-"`)), &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range out.Files[0].Changes {
		for _, n := range c.NotInspected {
			got[c.Name] = n.Version + ": " + strings.Join(n.Reasons, "; ")
		}
		if c.HasFlag(analyze.FlagNotInspected) != (len(c.NotInspected) > 0) {
			t.Errorf("%s: flags %v, not inspected %v", c.Name, c.Flags, c.NotInspected)
		}
	}
	if len(got) != 2 || !strings.HasPrefix(got["broken"], "1.0.0: the archive cannot be read") || got["gone"] != "2.0.0: not found in the registry (a private package?)" {
		t.Errorf("not inspected: %q", got)
	}

	for policy, want := range map[string]int{"malicious-code": ExitFailed, "suspicious-code": ExitFailed, "not-inspected": ExitFailed, "typosquat": ExitOK} {
		if r := auditRun(t, url, entries, "--fail-on", policy); r.code != want {
			t.Errorf("--fail-on %s: exit %d, want %d\n%s", policy, r.code, want, r.stdout)
		}
	}
	r = auditRun(t, url, entries, "--fail-on", "malicious-code,suspicious-code,not-inspected")
	if n := strings.Count(r.stdout, "was not fully inspected"); n != 2 {
		t.Errorf("%d problems, want one for each of two packages\n%s", n, r.stdout)
	}

	// A package the registry does not know is named, but only fails when
	// asked to: it would keep every project with private packages red.
	private := `"node_modules/gone":{"version":"2.0.0"}`
	for policy, want := range map[string]int{"malicious-code": ExitOK, "suspicious-code": ExitOK, "not-inspected": ExitFailed} {
		if r := auditRun(t, url, private, "--fail-on", policy); r.code != want || !strings.Contains(r.stdout, "2.0.0: not found in the registry") {
			t.Errorf("private package, --fail-on %s: exit %d, want %d\n%s", policy, r.code, want, r.stdout)
		}
	}

	cfg := filepath.Join(t.TempDir(), "c.yml")
	write(t, cfg, []byte("ignore:\n  - {package: broken, reason: reviewed by hand}\n  - {package: gone, reason: from our own registry}\n"))
	if r := auditRun(t, url, entries, "--config", cfg); r.code != ExitOK || !strings.Contains(r.stdout, "reviewed by hand") {
		t.Errorf("ignored: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

func TestLinkedLockfilesAreRefused(t *testing.T) {
	dir := newRepo(t)
	outside := t.TempDir()
	write(t, filepath.Join(outside, "requirements.txt"), []byte("canary123==1.0\n"))
	write(t, filepath.Join(dir, "real.txt"), []byte("six==1.16.0\n"))
	write(t, filepath.Join(dir, "requirements.txt"), []byte("six==1.16.0\n"))
	if err := os.Symlink(filepath.Join(outside, "requirements.txt"), filepath.Join(dir, "dev-requirements.txt")); err != nil {
		t.Skip(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "sub")); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "links")

	for name, args := range map[string][]string{
		"found in the work tree": {"--base", "HEAD~1"},
		"found in a commit":      {"--base", "HEAD~1", "--head", "HEAD"},
		"named, with --base":     {"--base", "HEAD~1", "dev-requirements.txt"},
		"one of two files":       {"requirements.txt", "dev-requirements.txt"},
		"old of two files":       {"dev-requirements.txt", "requirements.txt"},
		"in a commit":            {"requirements.txt", "HEAD:dev-requirements.txt"},
		"in a linked folder":     {"requirements.txt", "sub/requirements.txt"},
		"a folder":               {"--type", "requirements.txt", "requirements.txt", "sub"},
	} {
		r := runCLI(t, dir, append(args, "--offline")...)
		if r.code != ExitError || !strings.Contains(r.stderr, "refusing to read") || strings.Contains(r.stdout+r.stderr, "canary123") {
			t.Errorf("%s: exit %d\n%s%s", name, r.code, r.stdout, r.stderr)
		}
	}

	// Replacing the link with a real lockfile must not be refused.
	if err := os.Remove(filepath.Join(dir, "dev-requirements.txt")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "dev-requirements.txt"), []byte("six==1.16.0\n"))
	r := runCLI(t, dir, "--base", "HEAD", "--offline")
	if r.code != ExitOK || !strings.Contains(r.stdout, "+ six 1.16.0") || !strings.Contains(r.stdout, "symbolic link") {
		t.Errorf("link replaced: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

// Violations on standard error end up in CI logs, where a line starting
// with "::" is a command.
func TestLogLinesCannotBeForged(t *testing.T) {
	dir := newRepo(t)
	name := "a\n::error::forged\x1b[2J"
	if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
		t.Skip(err)
	}
	write(t, filepath.Join(dir, name, "requirements.txt"), []byte("x @ https://evil.example/x.zip\n"))
	for _, args := range [][]string{{"--format", "markdown"}, {"--format", "text"}, {"--format", "text", "--min-age", "\n::error::x"}} {
		r := runCLI(t, dir, append(args, "--offline", "--fail-on", "non-registry")...)
		if r.code == ExitOK {
			t.Errorf("%q: exit 0", args)
		}
		for _, line := range strings.Split(r.stdout+r.stderr, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "::") || strings.Contains(line, "\x1b") {
				t.Errorf("%q: line %q", args, line)
			}
		}
	}
}

// Only a version the registry does not know is excused. An archive that is
// gone, refused or altered fails the code gates, each with its own reason.
func TestDownloadFailuresFailTheGate(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		want   string
	}{
		"altered": {http.StatusOK, "the archive does not match the registry's digest"},
		"missing": {http.StatusNotFound, "the archive is listed by the registry, which does not have it"},
		"refused": {http.StatusForbidden, "download failed: "},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/v1/querybatch":
				_, _ = w.Write([]byte(`{"results":[{}]}`))
			case strings.HasPrefix(r.URL.Path, "/tgz"):
				w.WriteHeader(tc.status)
				_, _ = w.Write(leftLibTgz(t, "1.0.0", false, 0))
			default:
				fmt.Fprintf(w, `{"dist":{"tarball":"http://%s/tgz","integrity":"sha512-AAAA"}}`, r.Host)
			}
		}))
		r := auditRun(t, srv.URL, `"node_modules/x":{"version":"1.0.0"}`)
		srv.Close()
		if r.code != ExitFailed || !strings.Contains(r.stdout, "1.0.0: "+tc.want) {
			t.Errorf("%s: exit %d\n%s%s", name, r.code, r.stdout, r.stderr)
		}
		if strings.Contains(r.stdout, "could not be downloaded") != (name != "altered") {
			t.Errorf("%s: wrong note\n%s", name, r.stdout)
		}
	}
}
