package analyze

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/depsdev"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
)

var now = time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)

// vulnsByVersion maps "name@version" to the OSV IDs affecting it.
var vulnsByVersion = map[string][]string{
	"lib@1.0.0":   {"GHSA-old", "GHSA-both"},
	"lib@2.0.0":   {"GHSA-both", "GHSA-new"},
	"multi@1.0.0": {"GHSA-kept"},
	"multi@0.5.0": {"GHSA-kept"},
	"fresh@1.0.0": {"GHSA-crit"},
}

var records = map[string]string{
	"GHSA-old":  `{"id":"GHSA-old","summary":"old flaw","database_specific":{"severity":"LOW"}}`,
	"GHSA-both": `{"id":"GHSA-both","summary":"in both","database_specific":{"severity":"MODERATE"}}`,
	"GHSA-new":  `{"id":"GHSA-new","summary":"new flaw","database_specific":{"severity":"HIGH"}}`,
	"GHSA-kept": `{"id":"GHSA-kept","summary":"kept flaw"}`,
	"GHSA-crit": `{"id":"GHSA-crit","summary":"critical flaw","database_specific":{"severity":"CRITICAL"},
		"affected":[{"package":{"name":"fresh","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"fixed":"2.1.0"}]},
			{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.5"}]}]}]}`,
}

var metadata = map[string]string{
	"lib/1.0.0":     `{"publishedAt":"2020-01-01T00:00:00Z","licenses":["MIT"]}`,
	"lib/2.0.0":     `{"publishedAt":"2026-12-12T00:00:00Z","licenses":["GPL-3.0-only"],"isDeprecated":true}`,
	"fresh/1.0.0":   `{"publishedAt":"2025-01-01T00:00:00Z","licenses":["Apache-2.0"]}`,
	"multi/0.5.0":   `{"publishedAt":"2019-01-01T00:00:00Z","licenses":["MIT"]}`,
	"scripty/1.1.0": `{"publishedAt":"2024-01-01T00:00:00Z"}`,
}

func servers(t *testing.T) (*osv.Client, *depsdev.Client) {
	t.Helper()
	o := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			var body struct {
				Queries []struct {
					Package struct{ Name string } `json:"package"`
					Version string                `json:"version"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			var results []map[string]any
			for _, q := range body.Queries {
				var vs []map[string]string
				for _, id := range vulnsByVersion[q.Package.Name+"@"+q.Version] {
					vs = append(vs, map[string]string{"id": id})
				}
				results = append(results, map[string]any{"vulns": vs})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			return
		}
		rec, ok := records[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(rec))
	}))
	d := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// /v3/systems/npm/packages/NAME/versions/VERSION
		parts := strings.Split(r.URL.Path, "/")
		m, ok := metadata[parts[5]+"/"+parts[7]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(m))
	}))
	t.Cleanup(o.Close)
	t.Cleanup(d.Close)
	return osv.NewClient(o.URL), depsdev.NewClient(d.URL)
}

func npm(path string, pkgs ...lockfile.Package) *lockfile.Lockfile {
	for i := range pkgs {
		pkgs[i].Ecosystem = lockfile.Npm
	}
	return &lockfile.Lockfile{Path: path, Format: lockfile.FormatNpm, Ecosystem: lockfile.Npm, Tool: lockfile.ToolNpm, Packages: pkgs}
}

func p(name, version string) lockfile.Package { return lockfile.Package{Name: name, Version: version} }

func run(t *testing.T) map[string]Change {
	t.Helper()
	o, d := servers(t)
	before := npm("package-lock.json", p("lib", "1.0.0"), p("multi", "1.0.0"), p("gone", "1.0.0"), p("scripty", "1.0.0"))
	scripty := p("scripty", "1.1.0")
	scripty.InstallScript = true
	after := npm("package-lock.json", p("lib", "2.0.0"), p("multi", "1.0.0"), p("multi", "0.5.0"), p("fresh", "1.0.0"), scripty)
	after.Warnings = []string{"skipped 1 package"}
	res, err := Run(context.Background(), []Input{{Before: before, After: after}}, Options{OSV: o, DepsDev: d, MinAge: 7 * 24 * time.Hour, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 || !res.VulnsChecked || !res.MetadataChecked || len(res.Notes) != 0 {
		t.Fatalf("result = %+v", res)
	}
	if !reflect.DeepEqual(res.Files[0].Warnings, []string{"skipped 1 package"}) {
		t.Errorf("warnings = %v", res.Files[0].Warnings)
	}
	out := map[string]Change{}
	for _, c := range res.Files[0].Changes {
		out[c.Name] = c
	}
	return out
}

func vulnIDs(vs []Vuln) []string {
	var out []string
	for _, v := range vs {
		out = append(out, v.ID)
	}
	return out
}

func TestRun(t *testing.T) {
	got := run(t)
	lib := got["lib"]
	if lib.Kind != diff.Upgraded {
		t.Errorf("lib kind = %s", lib.Kind)
	}
	if ids := vulnIDs(lib.Introduced); !reflect.DeepEqual(ids, []string{"GHSA-new"}) {
		t.Errorf("lib introduced = %v", ids)
	}
	if ids := vulnIDs(lib.Remaining); !reflect.DeepEqual(ids, []string{"GHSA-both"}) {
		t.Errorf("lib remaining = %v", ids)
	}
	if ids := vulnIDs(lib.Resolved); !reflect.DeepEqual(ids, []string{"GHSA-old"}) {
		t.Errorf("lib resolved = %v", ids)
	}
	wantFlags := []Flag{FlagVulnerable, FlagRecent, FlagLicenseChanged, FlagDeprecated, FlagMajor}
	if !reflect.DeepEqual(lib.Flags, wantFlags) {
		t.Errorf("lib flags = %v, want %v", lib.Flags, wantFlags)
	}
	if lib.License != "GPL-3.0-only" || lib.PreviousLicense != "MIT" || lib.PublishedAt == nil {
		t.Errorf("lib metadata = %+v", lib)
	}

	// multi gained 0.5.0, which has the same flaw as the kept 1.0.0.
	multi := got["multi"]
	if multi.Kind != diff.Changed || len(multi.Introduced) != 0 || vulnIDs(multi.Remaining)[0] != "GHSA-kept" || len(multi.Resolved) != 0 {
		t.Errorf("multi = %+v", multi)
	}

	fresh := got["fresh"]
	if fresh.Kind != diff.Added || vulnIDs(fresh.Introduced)[0] != "GHSA-crit" || fresh.License != "Apache-2.0" {
		t.Errorf("fresh = %+v", fresh)
	}
	want := &Remedy{Version: "1.0.5", Command: "npm install fresh@1.0.5"}
	if r := fresh.Introduced[0].Remedy; !reflect.DeepEqual(r, want) {
		t.Errorf("fresh remedy = %+v, want %+v", r, want)
	}
	if r := lib.Remaining[0].Remedy; r == nil || r.Version != "" || r.Hint != "no fixed version yet" {
		t.Errorf("lib remaining remedy = %+v, want no fixed version", r)
	}
	if len(lib.Resolved) > 0 && lib.Resolved[0].Remedy != nil {
		t.Errorf("resolved vulnerabilities need no remedy: %+v", lib.Resolved[0].Remedy)
	}
	if fresh.HasFlag(FlagRecent) || fresh.HasFlag(FlagLicenseChanged) {
		t.Errorf("fresh flags = %v", fresh.Flags)
	}

	if s := got["scripty"]; !s.HasFlag(FlagInstallScript) || s.HasFlag(FlagRecent) {
		t.Errorf("scripty flags = %v", s.Flags)
	}
	if g := got["gone"]; g.Kind != diff.Removed || len(g.Flags) != 0 {
		t.Errorf("gone = %+v", g)
	}
}

func TestOffline(t *testing.T) {
	before := npm("a", p("x", "1.0.0"))
	after := npm("a", p("x", "2.0.0"))
	res, err := Run(context.Background(), []Input{{before, after}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := res.Files[0].Changes[0]
	if res.VulnsChecked || res.MetadataChecked || len(c.Introduced) != 0 || !reflect.DeepEqual(c.Flags, []Flag{FlagMajor}) {
		t.Errorf("offline result = %+v / %+v", res, c)
	}
}

func TestPolicy(t *testing.T) {
	o, d := servers(t)
	before := npm("package-lock.json", p("lib", "1.0.0"))
	after := npm("package-lock.json", p("lib", "2.0.0"), p("multi", "1.0.0"))
	res, err := Run(context.Background(), []Input{{before, after}}, Options{OSV: o, DepsDev: d, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	// lib introduces GHSA-new (high); multi introduces GHSA-kept (unknown).
	cases := map[string]int{
		"":                 0,
		"none":             0,
		"critical":         1, // only the unknown-severity one, fail-safe
		"high":             2,
		"any":              2,
		"low,deprecated":   3,
		"deprecated,major": 2,
		"recent":           0,
	}
	for spec, want := range cases {
		pol, err := ParsePolicy(spec)
		if err != nil {
			t.Fatalf("%q: %v", spec, err)
		}
		if got := res.Violations(pol); len(got) != want {
			t.Errorf("--fail-on %q: %d violations %v, want %d", spec, len(got), got, want)
		}
	}
	for _, bad := range []string{"high,low", "bogus", "severe"} {
		if _, err := ParsePolicy(bad); err == nil {
			t.Errorf("ParsePolicy(%q) should fail", bad)
		}
	}
}

func TestNormLicense(t *testing.T) {
	if normLicense("MIT AND Apache-2.0") != normLicense("(Apache-2.0 AND MIT)") {
		t.Error("license expressions should compare equal")
	}
	if normLicense("MIT") == normLicense("ISC") {
		t.Error("different licenses compared equal")
	}
}

func TestComputeFix(t *testing.T) {
	v := Vuln{Vuln: osv.Vuln{Fixed: []string{"6.10.3", "6.2.4", "6.7.3", "6.9.7"}}, Versions: []string{"6.7.0"}}
	computeFix(&v)
	if v.Fix != "6.7.3" {
		t.Errorf("fix = %q, want 6.7.3", v.Fix)
	}
	v = Vuln{Vuln: osv.Vuln{Fixed: []string{"1.0.0"}}, Versions: []string{"2.0.0"}}
	computeFix(&v)
	if v.Fix != "" {
		t.Errorf("fix = %q, want none", v.Fix)
	}
}

func TestMajorBumpGo(t *testing.T) {
	for _, c := range []struct {
		from, to string
		want     bool
	}{{"v0.17.0", "v0.33.0", false}, {"v0.9.0", "v1.0.0", true}, {"v1.9.0", "v1.10.0", false}, {"v2.0.0+incompatible", "v3.0.0+incompatible", true}} {
		ch := diff.Change{Ecosystem: lockfile.Go, Kind: diff.Upgraded, From: []string{c.from}, To: []string{c.to}}
		if got := majorBump(ch); got != c.want {
			t.Errorf("majorBump(%s → %s) = %v, want %v", c.from, c.to, got, c.want)
		}
	}
}
