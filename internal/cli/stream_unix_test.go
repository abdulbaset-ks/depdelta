//go:build unix

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// depdelta <(git show main:requirements.txt) requirements.txt: the shell
// names a pipe on the command line.
func TestTypedPipes(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "requirements.txt"), []byte("six==1.16.0\n"))
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	feed := func() {
		go func() { _ = os.WriteFile(fifo, []byte("six==1.15.0\n"), 0) }()
	}
	feed()
	if r := runCLI(t, dir, "--offline", "fifo", "requirements.txt"); r.code != ExitOK || !strings.Contains(r.stdout, "six 1.15.0 → 1.16.0") {
		t.Errorf("pipe: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if r := runCLI(t, dir, "--offline", "/dev/null", "requirements.txt"); r.code != ExitOK || !strings.Contains(r.stdout, "+ six 1.16.0") {
		t.Errorf("/dev/null: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	// A link to a pipe is a link: a change can plant one.
	if err := os.Symlink("fifo", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, dir, "--offline", "link", "requirements.txt"); r.code != ExitError || !strings.Contains(r.stderr, "refusing to read") {
		t.Errorf("link: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	// With --base, a pipe in the work tree is refused.
	git(t, dir, "init", "-q")
	git(t, dir, "add", "requirements.txt")
	git(t, dir, "commit", "-qm", "one")
	if err := os.Remove(filepath.Join(dir, "requirements.txt")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "requirements.txt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, dir, "--offline", "--base", "HEAD", "requirements.txt"); r.code != ExitError || !strings.Contains(r.stderr, "refusing to read") {
		t.Errorf("--base: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

// The real thing, through a shell and the built program.
func TestProcessSubstitution(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil || testing.Short() {
		t.Skip("needs bash")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "depdelta")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/depdelta").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	write(t, filepath.Join(dir, "requirements.txt"), []byte("six==1.16.0\n"))
	write(t, filepath.Join(dir, "old.txt"), []byte("six==1.15.0\n"))
	for _, script := range []string{
		`./depdelta --offline <(cat old.txt) requirements.txt`,
		`cat old.txt | ./depdelta --offline /dev/stdin requirements.txt`,
		`./depdelta --offline /dev/stdin requirements.txt < old.txt`,
		`./depdelta --offline --type requirements.txt <(cat old.txt) <(cat requirements.txt)`,
	} {
		cmd := exec.Command(bash, "-c", script)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "six 1.15.0 → 1.16.0") {
			t.Errorf("%s: %v\n%s", script, err, out)
		}
	}
}
