package cli

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func sourceChangeRun(t *testing.T, before, after, config string, extra ...string) result {
	t.Helper()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "old", "package-lock.json"), []byte(before))
	write(t, filepath.Join(dir, "new", "package-lock.json"), []byte(after))
	if config != "" {
		write(t, filepath.Join(dir, ".depdelta.yml"), []byte(config))
	}
	return runCLI(t, dir, append([]string{"--offline", "old/package-lock.json", "new/package-lock.json"}, extra...)...)
}

// lockFrom writes a package-lock.json with n packages from one host.
func lockFrom(n int, host, version, sum string) string {
	var b strings.Builder
	b.WriteString(`{"lockfileVersion":3,"packages":{"":{"name":"app"}`)
	for i := range n {
		fmt.Fprintf(&b, `,"node_modules/p%d":{"version":"%s","resolved":"https://%s/p%d/-/p%d-%s.tgz","integrity":"sha512-%s"}`, i, version, host, i, i, version, sum)
	}
	return b.String() + "}}"
}

func TestSourceChangedReport(t *testing.T) {
	const public, corp = "registry.npmjs.org", "npm.corp.example"
	allow := "sources:\n  allow: [" + corp + "]\n"
	cases := []struct {
		name                  string
		before, after, config string
		failOn                string
		code                  int
		want, reject          []string
	}{
		{name: "digest", before: lockFrom(3, public, "1.0.0", "AAAA"), after: lockFrom(3, public, "1.0.0", "BBBB"), failOn: "source-changed", code: ExitFailed,
			want: []string{"~ p0 1.0.0", "with a different digest", "flags: 3 source-changed"}, reject: []string{"non-registry"}},
		{name: "digest on an allowed host", before: lockFrom(1, corp, "1.0.0", "AAAA"), after: lockFrom(1, corp, "1.0.0", "BBBB"), config: allow, failOn: "source-changed", code: ExitFailed,
			want: []string{"flags: 1 source-changed"}},
		{name: "move to a mirror", before: lockFrom(30, public, "1.0.0", "AAAA"), after: lockFrom(30, corp, "1.0.0", "AAAA"), failOn: "non-registry", code: ExitFailed,
			want: []string{"now from https://npm.corp.example instead of https://registry.npmjs.org (also 29 other packages)", "flags: 1 non-registry, 1 source-changed"}},
		{name: "move to an allowed mirror", before: lockFrom(30, public, "1.0.0", "AAAA"), after: lockFrom(30, corp, "1.0.0", "AAAA"), config: allow, failOn: "non-registry,source-changed", code: ExitOK,
			want: []string{"allowed by config"}},
		{name: "new lockfile", before: `{"lockfileVersion":3,"packages":{}}`, after: lockFrom(30, corp, "1.0.0", "AAAA"), failOn: "non-registry", code: ExitFailed,
			want: []string{"30 added", "not the public registry and new to this lockfile (also 29 other packages)", "flags: 1 non-registry"}},
		{name: "new lockfile, allowed", before: `{"lockfileVersion":3,"packages":{}}`, after: lockFrom(30, corp, "1.0.0", "AAAA"), config: allow, failOn: "non-registry", code: ExitOK},
		{name: "upgrades on the usual mirror", before: lockFrom(30, corp, "1.0.0", "AAAA"), after: lockFrom(31, corp, "1.0.1", "BBBB"), failOn: "non-registry,source-changed", code: ExitOK,
			reject: []string{"non-registry", "source-changed"}},
	}
	for _, c := range cases {
		for _, format := range []string{"text", "markdown", "json", "sarif"} {
			t.Run(c.name+"/"+format, func(t *testing.T) {
				r := sourceChangeRun(t, c.before, c.after, c.config, "--fail-on", c.failOn, "--format", format)
				if r.code != c.code {
					t.Fatalf("exit %d, want %d\n%s%s", r.code, c.code, r.stdout, r.stderr)
				}
				if format != "text" {
					return
				}
				for _, w := range c.want {
					if !strings.Contains(r.stdout, w) {
						t.Errorf("missing %q in:\n%s", w, r.stdout)
					}
				}
				for _, w := range c.reject {
					if strings.Contains(r.stdout, w) {
						t.Errorf("unexpected %q in:\n%s", w, r.stdout)
					}
				}
			})
		}
	}
}
