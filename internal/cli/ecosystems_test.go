package cli

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

func TestUsageListsEveryFormat(t *testing.T) {
	supported := usage[strings.Index(usage, "Supported:"):strings.Index(usage, "Flags:")]
	for _, f := range lockfile.Formats() {
		name := f
		if f == "requirements.txt" {
			name = "requirements*.txt"
		}
		if !strings.Contains(supported, name) {
			t.Errorf("usage does not list %s", name)
		}
	}
}

func TestBaseFindsMoreEcosystems(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	files := map[string]string{
		"ruby/Gemfile.lock":          "gemfile",
		"php/composer.lock":          "composer",
		"dotnet/packages.lock.json":  "nuget",
		"web/bun.lock":               "bun",
		"java/app/gradle.lockfile":   "gradle",
		"php/vendor/x/composer.lock": "composer", // dependency folder, ignored
	}
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	for dst, src := range files {
		write(t, filepath.Join(dir, filepath.FromSlash(dst)), fixture(t, src+"/old/"+filepath.Base(dst)))
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "base")
	git(t, dir, "checkout", "-q", "-b", "feature")
	for dst, src := range files {
		write(t, filepath.Join(dir, filepath.FromSlash(dst)), fixture(t, src+"/new/"+filepath.Base(dst)))
	}
	git(t, dir, "commit", "-q", "-am", "feature")

	r := runCLI(t, dir, "--base", "main", "--offline")
	if r.code != ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{
		"ruby/Gemfile.lock (RubyGems): 6 added, 7 upgraded",
		"php/composer.lock (Packagist): 4 added, 3 upgraded",
		"dotnet/packages.lock.json (NuGet): 2 added, 2 upgraded",
		"web/bun.lock (npm): 17 added, 1 upgraded",
		"java/app/gradle.lockfile (Maven): 4 added, 4 upgraded",
		// Git dependencies are listed and flagged. The path dependencies
		// (php's ../shared, web's ../config, ruby's engines/billing) stay
		// inside this repository, so they are its own code.
		"installed from git+https://github.com/acme/tiny-utils#5e1f2a3, not the registry (host github.com)",
		"flags: 3 non-registry, 5 major",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("missing %q in:\n%s", want, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "vendor") {
		t.Errorf("vendor/ should be ignored:\n%s", r.stdout)
	}
}
