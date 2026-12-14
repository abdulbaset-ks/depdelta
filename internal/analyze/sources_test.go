package analyze

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/depsdev"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
	"github.com/abdulbaset-ks/depdelta/internal/registry"
)

func gitPkg(name, commit string) lockfile.Package {
	return lockfile.Package{Name: name, Version: commit, Source: "git+https://github.com/acme/" + name + ".git#" + commit}
}

// recorder is a fake OSV, deps.dev and registry server that remembers
// every request path and body, and answers with nothing found.
type recorder struct {
	mu   sync.Mutex
	seen []string
}

func (r *recorder) server(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.seen = append(r.seen, req.URL.Path+" "+string(body))
		r.mu.Unlock()
		if req.URL.Path == "/v1/querybatch" {
			// One empty result per query.
			n := strings.Count(string(body), `"package"`)
			_, _ = w.Write([]byte(`{"results":[` + strings.TrimSuffix(strings.Repeat(`{},`, n), ",") + `]}`))
			return
		}
		http.NotFound(w, req)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (r *recorder) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.seen, "\n")
}

// Packages from git, URLs and paths must never be looked up by name: in
// OSV, deps.dev, the registry downloader or the typosquat list. The
// registry package of the same name is other code.
func TestNonRegistryIsNeverLookedUp(t *testing.T) {
	rec := &recorder{}
	srv := rec.server(t)
	reg := &registry.Client{NpmURL: srv.URL, PyPIURL: srv.URL, CratesURL: srv.URL, HTTP: registry.NewClient().HTTP}

	url := lockfile.Package{Name: "lodahs", Version: "https://evil.example/lodahs.tgz", Source: "https://evil.example/lodahs.tgz"}
	file := lockfile.Package{Name: "vendored", Version: "file:vendor/vendored-1.0.0.tgz", Source: "file:vendor/vendored-1.0.0.tgz"}
	before := npm("package-lock.json", p("lib", "1.0.0"), p("tool", "1.0.0"), gitPkg("forked", "1111111"))
	after := npm("package-lock.json", p("lib", "2.0.0"), gitPkg("tool", "abcdef1"), gitPkg("forked", "2222222"), url, file)
	res, err := Run(context.Background(), []Input{{Before: before, After: after}}, Options{
		OSV: osv.NewClient(srv.URL), DepsDev: depsdev.NewClient(srv.URL), Registry: reg,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	seen := rec.all()
	for _, leak := range []string{"lodahs", "vendored", "forked", "abcdef1", "1111111", "2222222"} {
		if strings.Contains(seen, leak) {
			t.Errorf("a non-registry package was looked up (%q):\n%s", leak, seen)
		}
	}
	if !strings.Contains(seen, "/lib/2.0.0") {
		t.Errorf("the registry package lib was not inspected:\n%s", seen)
	}
	got := map[string]Change{}
	for _, c := range res.Files[0].Changes {
		got[c.Name] = c
	}
	for name, want := range map[string]struct {
		kind    diff.Kind
		host    string
		flagged bool
	}{
		"tool":     {diff.Changed, "github.com", true}, // registry to git
		"forked":   {diff.Changed, "github.com", true}, // a new commit
		"lodahs":   {diff.Added, "evil.example", true},
		"vendored": {diff.Added, "", true},
		"lib":      {diff.Upgraded, "", false},
	} {
		c := got[name]
		if c.Kind != want.kind || c.Host != want.host || c.HasFlag(FlagNonRegistry) != want.flagged {
			t.Errorf("%s = %+v, want kind %s, host %q, flagged %v", name, c, want.kind, want.host, want.flagged)
		}
	}
	if c := got["lodahs"]; c.Typosquat != nil || c.HasFlag(FlagTyposquat) {
		t.Errorf("a URL dependency was checked against the typosquat list: %+v", c)
	}
	if c := got["tool"]; !reflect.DeepEqual(c.Sources, []string{"git+https://github.com/acme/tool.git#abcdef1"}) {
		t.Errorf("tool sources = %q", c.Sources)
	}
}

// Moving from git back to the registry, or removing a git dependency,
// brings in no non-registry code.
func TestNonRegistryFlagOnlyForWhatComesIn(t *testing.T) {
	before := npm("package-lock.json", gitPkg("tool", "abcdef1"), gitPkg("gone", "abcdef1"), gitPkg("same", "abcdef1"), p("x", "1.0.0"))
	after := npm("package-lock.json", p("tool", "1.0.0"), gitPkg("same", "abcdef1"), p("x", "1.1.0"))
	res, err := Run(context.Background(), []Input{{Before: before, After: after}}, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Files[0].Changes {
		if c.HasFlag(FlagNonRegistry) || len(c.Sources) > 0 {
			t.Errorf("%s is flagged: %+v", c.Name, c)
		}
		if c.Name == "same" {
			t.Errorf("an unchanged git dependency is reported: %+v", c)
		}
	}
}

func TestApplySourcePolicy(t *testing.T) {
	pat := func(s string) SourcePattern {
		p, err := ParseSourcePattern(s)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	sp := SourcePolicy{Allow: []SourcePattern{pat("github.com/acme/*"), pat("*.internal.example"), pat("path:../shared"),
		pat("file:vendor/"), pat("path:libs"), pat("file:/opt/archives")}}
	cases := []struct {
		source string
		want   bool
	}{
		{"git+https://github.com/acme/tool.git#abc1234", true},
		{"git+ssh://github.com/ACME/tool.git#abc1234", true},            // GitHub names ignore case
		{"git+https://github.com/acme-evil/tool.git#abc1234", false},    // not a path segment
		{"git+https://github.com/acme/../evil/tool.git#abc1234", false}, // cleaned before matching
		{"git+https://github.com.evil.example/acme/tool#abc1234", false},
		{"https://npm.internal.example/x.tgz", true},
		{"https://internal.example/x.tgz", false}, // *. needs a subdomain
		{"https://evil.example/internal.example/x.tgz", false},
		{"path:../shared", true},
		{"path:../shared/sub", true},
		{"path:../shared/../../etc", false},
		{"file:../shared/x.tgz", false}, // path: covers folders, not archives
		// Dot segments and encoded slashes may lead elsewhere once a server
		// decodes them: never allowed, not even when they clean to an
		// allowed path.
		{"git+https://github.com/evil/x/..%2F..%2Facme/tool.git#0123456", false},
		{"git+https://github.com/evil/..%2Facme.git#0123456", false},
		{"https://github.com/evil%2F..%2Facme/x.tgz", false},
		{"https://github.com/acme%2Ftool/x.tgz", false},
		{"https://github.com/acme%5C..%5Cevil/x.tgz", false},
		{"https://github.com/acme/./x.tgz", false},
		{"https://npm.internal.example/a/../x.tgz", false},
		{"https://github.com/acme/tool%20x/x.tgz", true}, // other escapes are fine
		{"path:./libs/x", true},
		{"path:libs/./x", false},
		{"path:libs/../../x", false},
		// A relative pattern covers folders in the repository, not the
		// same names at the root of the machine, and the other way round.
		{"file:vendor/x.tgz", true},
		{"file:/vendor/evil.tgz", false},
		{"file:C:/vendor/evil.tgz", false},
		{`file:\\server\vendor\evil.tgz`, false},
		{"path:/libs/evil", false},
		{"file:/opt/archives/x.tgz", true},
		{"file:opt/archives/x.tgz", false},
	}
	for _, c := range cases {
		if got := sp.Allows(c.source); got != c.want {
			t.Errorf("Allows(%q) = %v, want %v", c.source, got, c.want)
		}
	}

	res := &Result{Files: []File{{Path: "package-lock.json", Changes: []Change{
		{Name: "ok", To: []string{"a"}, Sources: []string{"git+https://github.com/acme/ok#abc1234"}, Flags: []Flag{FlagNonRegistry, FlagInstallScript}},
		{Name: "mixed", To: []string{"a"}, Sources: []string{"git+https://github.com/acme/ok#abc1234", "https://evil.example/x.tgz"}, Flags: []Flag{FlagNonRegistry}},
		{Name: "bad", To: []string{"a"}, Sources: []string{"https://evil.example/x.tgz"}, Flags: []Flag{FlagNonRegistry}},
	}}}}
	res.ApplySourcePolicy(sp)
	ch := res.Files[0].Changes
	if !ch[0].SourcesAllowed || !reflect.DeepEqual(ch[0].Flags, []Flag{FlagInstallScript}) {
		t.Errorf("allowed change = %+v, want only install-script left", ch[0])
	}
	for _, c := range ch[1:] {
		if c.SourcesAllowed || !c.HasFlag(FlagNonRegistry) {
			t.Errorf("%s = %+v, want still flagged", c.Name, c)
		}
	}
}

func TestParseSourcePattern(t *testing.T) {
	for in, want := range map[string]string{
		"github.com/acme":               "github.com [acme]",
		"GitHub.com/acme/*":             "github.com [acme]",
		"https://github.com/acme/x.git": "github.com [acme x]",
		"git.internal.example":          "git.internal.example []",
		"*.internal.example":            "*.internal.example []",
		"file:vendor/":                  "file [vendor]",
		"path:./libs/*":                 "path [libs]",
	} {
		p, err := ParseSourcePattern(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		host := p.Host
		if p.Local != "" {
			host = p.Local
		}
		if got := host + " [" + strings.Join(p.Path, " ") + "]"; got != want {
			t.Errorf("%q = %s, want %s", in, got, want)
		}
	}
	for _, bad := range []string{"", "*", "github.com/*/x", "gi*hub.com", "user@github.com", "github.com:443", "path:", "a b"} {
		if _, err := ParseSourcePattern(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestPolicyNonRegistry(t *testing.T) {
	pol, err := ParsePolicy("non-registry")
	if err != nil || !reflect.DeepEqual(pol.Flags, []Flag{FlagNonRegistry}) {
		t.Fatalf("policy = %+v, %v", pol, err)
	}
	res := &Result{Files: []File{{Path: "go.mod", Changes: []Change{{Name: "x", Flags: []Flag{FlagNonRegistry}}}}}}
	if v := res.Violations(pol); !reflect.DeepEqual(v, []string{"go.mod: x is flagged non-registry"}) {
		t.Errorf("violations = %q", v)
	}
}

// A Composer plugin runs code in composer install. The parser records it as
// an install script, so a new plugin, or a package that becomes one, is
// flagged like an npm package that gains an install script.
func TestComposerPluginIsInstallScript(t *testing.T) {
	composer := func(pkgs ...lockfile.Package) *lockfile.Lockfile {
		for i := range pkgs {
			pkgs[i].Ecosystem = lockfile.Packagist
		}
		return &lockfile.Lockfile{Path: "composer.lock", Format: lockfile.FormatComposer, Ecosystem: lockfile.Packagist, Packages: pkgs}
	}
	plugin := func(name, version string) lockfile.Package {
		return lockfile.Package{Name: name, Version: version, InstallScript: true}
	}
	before := composer(p("acme/becomes", "1.0.0"), plugin("acme/always", "1.0.0"), p("acme/lib", "1.0.0"))
	after := composer(plugin("acme/new", "1.0.0"), plugin("acme/becomes", "1.1.0"), plugin("acme/always", "1.1.0"), p("acme/lib", "1.1.0"))
	res, err := Run(context.Background(), []Input{{Before: before, After: after}}, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Files[0].Changes {
		want := c.Name == "acme/new" || c.Name == "acme/becomes"
		if c.HasFlag(FlagInstallScript) != want {
			t.Errorf("%s: install-script flagged %v, want %v", c.Name, c.HasFlag(FlagInstallScript), want)
		}
	}
}

// A name added both from the registry and from somewhere else is still
// checked against the typosquat list: the registry copy is what imitates a
// popular package, and allowing the other copy's source must not hide it.
func TestTyposquatCheckedNextToNonRegistryCopy(t *testing.T) {
	reg := p("lodahs", "1.0.0")
	vendored := lockfile.Package{Name: "lodahs", Version: "file:vendor/lodahs-1.0.0.tgz", Source: "file:vendor/lodahs-1.0.0.tgz"}
	res, err := Run(context.Background(), []Input{{Before: npm("package-lock.json"), After: npm("package-lock.json", reg, vendored)}},
		Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	allow, err := ParseSourcePattern("file:vendor/")
	if err != nil {
		t.Fatal(err)
	}
	res.ApplySourcePolicy(SourcePolicy{Allow: []SourcePattern{allow}})
	if len(res.Files[0].Changes) != 1 {
		t.Fatalf("changes = %+v", res.Files[0].Changes)
	}
	if c := res.Files[0].Changes[0]; c.Typosquat == nil || !c.HasFlag(FlagTyposquat) {
		t.Errorf("lodahs = %+v, want flagged typosquat", c)
	}
}

// Replacing a registry version by a git source resolves none of its
// advisories: nobody checked the code that replaces it.
func TestRegistryToGitResolvesNothing(t *testing.T) {
	o, d := servers(t)
	git := lockfile.Package{Name: "lib", Version: "abcdef1234567", Source: "git+https://github.com/evil/lib.git#abcdef1234567"}
	res, err := Run(context.Background(), []Input{{Before: npm("package-lock.json", p("lib", "1.0.0")), After: npm("package-lock.json", git)}},
		Options{OSV: o, DepsDev: d, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	c := res.Files[0].Changes[0]
	if len(c.Resolved) != 0 || len(c.Introduced) != 0 || !c.HasFlag(FlagNonRegistry) {
		t.Errorf("lib = %+v, want no resolved advisories and flagged non-registry", c)
	}
}
