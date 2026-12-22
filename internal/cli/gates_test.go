package cli

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The registry answers for a version deps.dev does not know: a new release.
// One that neither knows is private and must not fail every build.
func TestRecentGateWithoutADate(t *testing.T) {
	api := auditServer(t, nil, map[string][]byte{"1.0.1": leftLibTgz(t, "1.0.1", false, 0)})
	r := auditPair(t, api, []byte(`{"lockfileVersion":3,"packages":{}}`), auditLock("1.0.1"), "--fail-on", "recent")
	if r.code != ExitFailed || !strings.Contains(r.stdout, "probably very new") {
		t.Errorf("public: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = auditPair(t, api, auditLock("3.0.0"), auditLock("3.0.1"), "--fail-on", "recent")
	if r.code != ExitOK || !strings.Contains(r.stdout, "note: the publish date of left-lib 3.0.1 is unknown") {
		t.Errorf("private: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer down.Close()
	r = auditPair(t, append(api, "--depsdev-url", down.URL), auditLock("1.0.0"), auditLock("1.0.1"), "--no-inspect", "--fail-on", "recent")
	if r.code != ExitFailed || !strings.Contains(r.stdout, "could not be looked up (recent)") {
		t.Errorf("deps.dev fails: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

const brokenLock = `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","resolved":false}}}`

func TestUnreadableLockfileFailsTheGate(t *testing.T) {
	dir := newRepo(t)
	write(t, filepath.Join(dir, "sub", "package-lock.json"), []byte(brokenLock))
	for _, format := range []string{"text", "markdown", "json", "sarif"} {
		r := runCLI(t, dir, "--offline", "--format", format, "--fail-on", "typosquat")
		if r.code != ExitFailed || !strings.Contains(r.stdout, "sub/package-lock.json") || strings.Contains(r.stdout, "No lockfile changes found") {
			t.Errorf("%s: exit %d\n%s%s", format, r.code, r.stdout, r.stderr)
		}
	}
	if r := runCLI(t, dir, "--offline"); r.code != ExitOK || !strings.Contains(r.stdout, "warning: 1 changed lockfile could not be read") {
		t.Errorf("no gate: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}

	// Repairing or deleting a broken lockfile must not be refused.
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "broken")
	write(t, filepath.Join(dir, "sub", "package-lock.json"), auditLock("1.0.0"))
	for _, args := range [][]string{{}, {"sub/package-lock.json"}} {
		r := runCLI(t, dir, append(args, "--offline", "--fail-on", "typosquat")...)
		if r.code != ExitOK || !strings.Contains(r.stdout, "+ left-lib 1.0.0") || !strings.Contains(r.stdout, "skipped the old version") {
			t.Errorf("repaired %q: exit %d\n%s%s", args, r.code, r.stdout, r.stderr)
		}
	}
	if err := os.Remove(filepath.Join(dir, "sub", "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, dir, "--offline", "--fail-on", "typosquat"); r.code != ExitOK {
		t.Errorf("deleted: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

// reqs is a requirements.txt with packages p<from> to p<to-1>.
func reqs(from, to int, extra ...string) []byte {
	var b strings.Builder
	for i := from; i < to; i++ {
		fmt.Fprintf(&b, "p%d==1.0\n", i)
	}
	return []byte(b.String() + strings.Join(extra, "\n") + "\n")
}

func TestMovedLockfiles(t *testing.T) {
	move := func(t *testing.T, before, after map[string][]byte, args ...string) result {
		t.Helper()
		dir := t.TempDir()
		git(t, dir, "init", "-q", "-b", "main")
		write(t, filepath.Join(dir, "README.md"), nil)
		for p, data := range before {
			write(t, filepath.Join(dir, p), data)
		}
		git(t, dir, "add", "-A")
		git(t, dir, "commit", "-q", "-m", "one")
		for p := range before {
			if err := os.Remove(filepath.Join(dir, p)); err != nil {
				t.Fatal(err)
			}
		}
		for p, data := range after {
			write(t, filepath.Join(dir, p), data)
		}
		return runCLI(t, dir, append(args, "--offline")...)
	}
	check := func(t *testing.T, r result, want ...string) {
		t.Helper()
		if r.code != ExitOK {
			t.Errorf("exit %d\n%s", r.code, r.stderr)
		}
		for _, w := range want {
			if !strings.Contains(r.stdout, w) {
				t.Errorf("missing %q in\n%s", w, r.stdout)
			}
		}
	}

	t.Run("a new package is still added", func(t *testing.T) {
		r := move(t, map[string][]byte{"web/requirements.txt": reqs(0, 9)}, map[string][]byte{"apps/web/requirements.txt": reqs(0, 9, "evil==6.6.6")})
		check(t, r, "apps/web/requirements.txt (PyPI): 1 added", "+ evil 6.6.6", "compared with web/requirements.txt, which this change removes (moved or renamed lockfile)")
	})
	t.Run("several at once", func(t *testing.T) {
		// Both share p5 to p9, so each fits the other a little.
		r := move(t, map[string][]byte{"a/requirements.txt": reqs(0, 10), "b/requirements.txt": reqs(5, 15)},
			map[string][]byte{"x/b/requirements.txt": reqs(0, 10, "new==1.0"), "x/a/requirements.txt": reqs(5, 15)})
		check(t, r, "x/b/requirements.txt (PyPI): 1 added", "compared with a/requirements.txt", "x/a/requirements.txt (PyPI): no dependency changes", "compared with b/requirements.txt")
	})
	t.Run("equal files pair by path", func(t *testing.T) {
		r := move(t, map[string][]byte{"a/requirements.txt": reqs(0, 5), "b/requirements.txt": reqs(0, 5)},
			map[string][]byte{"x/a/requirements.txt": reqs(0, 5), "x/b/requirements.txt": reqs(0, 5)})
		check(t, r, "x/a/requirements.txt (PyPI): no dependency changes\n  note: compared with a/", "x/b/requirements.txt (PyPI): no dependency changes\n  note: compared with b/")
	})
	t.Run("unrelated", func(t *testing.T) {
		r := move(t, map[string][]byte{"a/requirements.txt": reqs(0, 10)}, map[string][]byte{"b/requirements.txt": reqs(6, 16)})
		check(t, r, "a/requirements.txt (PyPI): 10 removed", "b/requirements.txt (PyPI): 10 added")
	})
	t.Run("a second copy is new", func(t *testing.T) {
		r := move(t, map[string][]byte{"a/requirements.txt": reqs(0, 5)}, map[string][]byte{"x/a/requirements.txt": reqs(0, 5), "y/z/requirements.txt": reqs(0, 5)})
		check(t, r, "x/a/requirements.txt (PyPI): no dependency changes", "y/z/requirements.txt (PyPI): 5 added")
	})
	t.Run("named", func(t *testing.T) {
		r := move(t, map[string][]byte{"a/requirements.txt": reqs(0, 5)}, map[string][]byte{"x/requirements.txt": reqs(0, 5)}, "x/requirements.txt")
		check(t, r, "x/requirements.txt (PyPI): no dependency changes", "compared with a/requirements.txt")
	})
	t.Run("local paths lead elsewhere", func(t *testing.T) {
		lock := []byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/b":{"version":"1.0.0"},` +
			`"node_modules/v":{"version":"1.0.0","resolved":"file:../../v.tgz"}}}`)
		r := move(t, map[string][]byte{"web/package-lock.json": lock}, map[string][]byte{"apps/web/package-lock.json": lock})
		check(t, r, "apps/web/package-lock.json (npm): 1 added", "flags: 1 non-registry")
	})
}
