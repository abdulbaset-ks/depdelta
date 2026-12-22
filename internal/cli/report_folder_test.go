package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// In CI the work tree is the pull request's, links and all.
func TestReportFolderIsALink(t *testing.T) {
	dir, out := configRepo(t, "", ""), t.TempDir()
	write(t, filepath.Join(out, "depdelta.out"), []byte("keep"))
	if err := os.Symlink(out, filepath.Join(dir, "reports")); err != nil {
		t.Skip(err)
	}
	for _, option := range []string{"--sarif", "--output"} {
		r := runCLI(t, dir, "--base", "main", "--offline", option, "reports/depdelta.out")
		if b, _ := os.ReadFile(filepath.Join(out, "depdelta.out")); string(b) != "keep" || r.code != ExitError || !strings.Contains(r.stderr, "refusing to write") {
			t.Errorf("%s: exit %d, file %q\n%s", option, r.code, b, r.stderr)
		}
	}
}
