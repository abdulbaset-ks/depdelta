package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The action comments on lockfile changes and on changes to the policy, and
// stays quiet on other pull requests.
func TestActionComments(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a Unix shell")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	// Records what it is asked to do instead of calling GitHub.
	write(t, filepath.Join(bin, "gh"), []byte("#!/bin/sh\necho \"$*\" >> \"$GH_LOG\"\ncase \"$*\" in *graphql*) echo 'github-actions[bot]' ;; esac\n"))
	if err := os.Chmod(filepath.Join(bin, "gh"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		change  func(dir string)
		comment bool
	}{
		"config deleted":    {func(dir string) { os.Remove(filepath.Join(dir, ".depdelta.yml")) }, true},
		"something else":    {func(dir string) { write(t, filepath.Join(dir, "README"), []byte("x")) }, false},
		"lockfile and more": {func(dir string) { write(t, filepath.Join(dir, "requirements.txt"), []byte("idna==3.10\nother==1.0\n")) }, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := configRepo(t, "fail-on-flags: [non-registry]\n", "")
			head := exec.Command("git", "rev-parse", "HEAD")
			head.Dir = dir
			base, err := head.Output()
			if err != nil {
				t.Fatal(err)
			}
			c.change(dir)
			git(t, dir, "add", "-A")
			git(t, dir, "commit", "-qm", "change")
			tmp := t.TempDir()
			log := filepath.Join(tmp, "gh.log")
			cmd := exec.Command("bash", filepath.Join(root, "scripts", "action.sh"))
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GH_LOG="+log, "GITHUB_ACTION_PATH="+root, "RUNNER_TEMP="+tmp, "GITHUB_REPOSITORY=o/r", "PR_NUMBER=1", "EVENT_NAME=pull_request",
				"PR_BASE_SHA="+strings.TrimSpace(string(base)), "INPUT_ARGS=--offline", "GITHUB_OUTPUT="+filepath.Join(tmp, "out"), "GITHUB_STEP_SUMMARY="+filepath.Join(tmp, "summary"))
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			calls, _ := os.ReadFile(log)
			if got := strings.Contains(string(calls), "-X POST repos/o/r/issues/1/comments"); got != c.comment {
				t.Errorf("commented: %v, want %v\n%s\n%s", got, c.comment, out, calls)
			}
		})
	}
}
