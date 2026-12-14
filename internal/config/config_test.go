package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
)

const full = `# depdelta settings
fail-on: high
fail-on-flags: [malicious-code, Typosquat, license-denied]
licenses:
  allow: [MIT, Apache-2.0, BSD-3-Clause]
  deny:
    - GPL-3.0-only
ignore:
  - id: GHSA-35jh-r3h4-6jhm
    reason: only used at build time
    expires: 2027-01-31
  - package: left-pad
    version: 1.3.0
    ecosystem: NPM
    reason: vendored fork, reviewed
`

func TestParse(t *testing.T) {
	c, err := Parse(".depdelta.yml", []byte(full))
	if err != nil {
		t.Fatal(err)
	}
	if c.FailOn != "high" || !reflect.DeepEqual(c.FailOnFlags, []string{"malicious-code", "typosquat", "license-denied"}) {
		t.Errorf("fail-on = %q %q", c.FailOn, c.FailOnFlags)
	}
	if got := c.FailOnValue(); got != "high,malicious-code,typosquat,license-denied" {
		t.Errorf("FailOnValue = %q", got)
	}
	want := analyze.LicensePolicy{Allow: []string{"MIT", "Apache-2.0", "BSD-3-Clause"}, Deny: []string{"GPL-3.0-only"}}
	if !reflect.DeepEqual(c.Licenses, want) {
		t.Errorf("licenses = %+v", c.Licenses)
	}
	if len(c.Ignore) != 2 {
		t.Fatalf("ignore = %+v", c.Ignore)
	}
	first, second := c.Ignore[0], c.Ignore[1]
	if first.ID != "GHSA-35jh-r3h4-6jhm" || first.Expires != "2027-01-31" || first.Line != 9 ||
		!first.Until.Equal(time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("first entry = %+v", first)
	}
	if second.Package != "left-pad" || second.Version != "1.3.0" || second.Ecosystem != "npm" || !second.Until.IsZero() {
		t.Errorf("second entry = %+v", second)
	}
}

func TestParseSources(t *testing.T) {
	c, err := Parse("c.yml", []byte("fail-on-flags: [non-registry]\nsources:\n  allow:\n    - github.com/acme/*\n    - https://git.internal.example\n    - file:vendor/\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.FailOnValue() != "non-registry" || len(c.Sources.Allow) != 3 {
		t.Fatalf("config = %+v", c)
	}
	for src, want := range map[string]bool{
		"git+https://github.com/acme/tool.git#abc1234": true,
		"git+https://github.com/evil/tool.git#abc1234": false,
		"https://git.internal.example/x/y.tgz":         true,
		"file:vendor/x-1.0.0.tgz":                      true,
		"file:other/x-1.0.0.tgz":                       false,
	} {
		if got := c.Sources.Allows(src); got != want {
			t.Errorf("Allows(%q) = %v, want %v", src, got, want)
		}
	}
}

func TestParseEmpty(t *testing.T) {
	for _, in := range []string{"", "# nothing yet\n", "---\n", "fail-on: none\n---\n", "---\n---\n"} {
		c, err := Parse("c.yml", []byte(in))
		if err != nil || c.FailOnValue() != "none" || len(c.Ignore) != 0 || !c.Licenses.Empty() {
			t.Errorf("%q: %+v, %v", in, c, err)
		}
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct{ in, want string }{
		{"fail-on: high\nfial-on-flags: [typosquat]\n", `c.yml:2: unknown key "fial-on-flags" in the top level (known keys: fail-on, fail-on-flags, ignore, licenses, sources, vulnerability-scope)`},
		{"licenses:\n  allow: [MIT]\n  denny: [GPL-3.0-only]\n", `c.yml:3: unknown key "denny" in licenses (known keys: allow, deny)`},
		{"ignore:\n  - id: X\n    reason: r\n    expiry: 2027-01-01\n", `c.yml:4: unknown key "expiry" in an ignore entry`},
		{"ignore:\n  - id: GHSA-1\n", "c.yml:2: the ignore entry for GHSA-1 needs a reason"},
		{"ignore:\n  - id: GHSA-1\n    reason: \"\"\n", "needs a reason"},
		{"ignore:\n  - reason: r\n", "needs an id (a vulnerability) or a package"},
		{"ignore:\n  - id: X\n    version: 1.0.0\n    reason: r\n", "with a version needs a package"},
		{"ignore:\n  - id: X\n    reason: r\n    expires: 31/01/2027\n", `c.yml:4: expires "31/01/2027" is not a date like 2027-01-31`},
		{"ignore:\n  - package: x\n    ecosystem: cocoapods\n    reason: r\n", `unknown ecosystem "cocoapods"`},
		{"ignore:\n  id: X\n", "ignore must be a list"},
		{"fail-on: severe\n", `c.yml:1: fail-on: unknown severity "severe"`},
		{"fail-on: high,typosquat\n", "fail-on takes one severity; put flags under fail-on-flags"},
		{"fail-on: typosquat\n", "put flags under fail-on-flags"},
		{"fail-on: [high]\n", "fail-on must be a single value"},
		{"fail-on-flags: typosquat\n", "fail-on-flags must be a list"},
		{"fail-on-flags:\n  - typosquat\n  - typo\n", `c.yml:3: unknown flag "typo"`},
		{"fail-on-flags: [license-denied]\n", "no licenses section"},
		{"fail-on: high\nfail-on: low\n", `c.yml:2: key "fail-on" is repeated`},
		{"- a\n- b\n", "the top level must be a mapping"},
		{"fail-on: [\n", "c.yml: line 1:"},
		{"---\n---\nfail-on: high\n", "c.yml:3: a second YAML document"},
		{"fail-on: high\n---\nfail-on: none\n", "c.yml:3: a second YAML document"},
		{"fail-on: high\n---\nfail-on: [\n", "c.yml: line 3:"},
		{"fail-on: high\nvulnerability-scope: dev\n", `c.yml:2: vulnerability-scope: unknown value "dev" (use all, or runtime`},
		{"vulnerability-scope: runtime-only\n", `c.yml:1: vulnerability-scope: unknown value "runtime-only"`},
		{"vulnerability-scope: \"\"\n", `c.yml:1: vulnerability-scope: unknown value ""`},
		{"vulnerability-scope:\n", "c.yml:1: vulnerability-scope must be a single value"},
		{"vulnerability-scope: [runtime]\n", "vulnerability-scope must be a single value"},
		{"vulnerability-scope: runtime\nvulnerability-scope: all\n", `c.yml:2: key "vulnerability-scope" is repeated`},
		{"sources:\n  alow: [github.com/acme]\n", `c.yml:2: unknown key "alow" in sources (known keys: allow)`},
		{"sources: [github.com/acme]\n", "sources must be a mapping"},
		{"sources:\n  allow: github.com/acme\n", "sources.allow must be a list"},
		{"sources:\n  allow:\n    - github.com/acme\n    - \"*\"\n", `c.yml:4: sources.allow: source "*": give a host`},
		{"sources:\n  allow: [github.com/*/tools]\n", "a * may only start the host"},
		{"sources:\n  allow: [\"git@github.com:acme\"]\n", "write a host and an optional path"},
		{"sources:\n  allow: [\"file:\"]\n", `give a path after the "file:" prefix`},
		{"fail-on-flags: [non-registy]\n", `unknown flag "non-registy"`},
	}
	for _, c := range cases {
		_, err := Parse("c.yml", []byte(c.in))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: error %v, want %q", c.in, err, c.want)
		}
	}
}

func TestVulnerabilityScope(t *testing.T) {
	for in, want := range map[string]string{
		"fail-on: high\n": "",
		"fail-on: high\nvulnerability-scope: runtime\n": "runtime",
		"vulnerability-scope: Runtime\n":                "runtime",
		"vulnerability-scope: all\n":                    "all",
	} {
		c, err := Parse("c.yml", []byte(in))
		if err != nil || c.VulnerabilityScope != want {
			t.Errorf("%q: scope %q, %v; want %q", in, c.VulnerabilityScope, err, want)
		}
	}
}

func TestActiveIgnores(t *testing.T) {
	c, err := Parse(".depdelta.yml", []byte(full))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		now     time.Time
		active  int
		expired bool
	}{
		{time.Date(2027, 1, 30, 12, 0, 0, 0, time.UTC), 2, false},
		// The expiry day itself still applies, to its last second.
		{time.Date(2027, 1, 31, 23, 59, 59, 0, time.UTC), 2, false},
		{time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC), 1, true},
	}
	for _, tc := range cases {
		active, warnings := c.ActiveIgnores(tc.now)
		if len(active) != tc.active || (len(warnings) > 0) != tc.expired {
			t.Errorf("%v: %d active, warnings %q", tc.now, len(active), warnings)
		}
		if tc.expired {
			want := ".depdelta.yml:9: ignore entry for GHSA-35jh-r3h4-6jhm expired on 2027-01-31 and no longer applies (reason was: only used at build time)"
			if warnings[0] != want {
				t.Errorf("warning = %q\nwant      %q", warnings[0], want)
			}
			if active[0].Package != "left-pad" {
				t.Errorf("wrong entry kept: %+v", active[0])
			}
		}
	}
}

// A reason may hold YAML escapes; the warning goes to a terminal and must not
// carry control characters.
func TestExpiredWarningIsSanitized(t *testing.T) {
	c, err := Parse(".depdelta.yml", []byte("ignore:\n  - id: \"X\\u202e\"\n    reason: \"\\e[2Jgone\\nnext\"\n    expires: 2020-01-01\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, warnings := c.ActiveIgnores(time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC))
	want := ".depdelta.yml:2: ignore entry for X? expired on 2020-01-01 and no longer applies (reason was: ?[2Jgone next)"
	if len(warnings) != 1 || warnings[0] != want {
		t.Errorf("warnings = %q, want %q", warnings, want)
	}
}

func TestFind(t *testing.T) {
	dir := t.TempDir()
	if p, err := Find(dir); p != "" || err != nil {
		t.Errorf("empty dir: %q, %v", p, err)
	}
	alt := filepath.Join(dir, ".depdelta.yaml")
	if err := os.WriteFile(alt, []byte("fail-on: low\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p, err := Find(dir); p != alt || err != nil {
		t.Errorf(".yaml: %q, %v", p, err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".depdelta.yml"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Find(dir); err == nil || !strings.Contains(err.Error(), "keep one") {
		t.Errorf("both files: %v", err)
	}
	c, err := Load(alt, ".depdelta.yaml")
	if err != nil || c.FailOn != "low" || c.Path != ".depdelta.yaml" {
		t.Errorf("Load: %+v, %v", c, err)
	}
}

func TestEveryEcosystemAccepted(t *testing.T) {
	for _, eco := range []string{"rubygems", "Packagist", "nuget", "Maven", "crates.io"} {
		c, err := Parse("c.yml", []byte("ignore:\n  - package: x\n    ecosystem: "+eco+"\n    reason: r\n"))
		if err != nil || len(c.Ignore) != 1 {
			t.Errorf("%s: %v", eco, err)
		}
	}
}
