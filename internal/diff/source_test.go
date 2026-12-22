package diff

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

const (
	npmjs = "https://registry.npmjs.org"
	yarn  = "https://registry.yarnpkg.com"
	corp  = "https://npm.corp.example/npm"
	evil  = "https://evil.example"
)

func regPkg(name, version, registry, sha512 string) lockfile.Package {
	p := lockfile.Package{Name: name, Version: version}
	if registry != "" {
		p.Registries = []string{registry}
	}
	if sha512 != "" {
		p.Digests = []lockfile.Digest{{Algo: "sha512", Value: sha512}}
	}
	return p
}

func npmFile(ps ...lockfile.Package) *lockfile.Lockfile {
	return &lockfile.Lockfile{Format: lockfile.FormatNpm, Ecosystem: lockfile.Npm, Packages: ps}
}

// many returns n packages from one registry.
func many(n int, registry, version, digest string) (ps []lockfile.Package) {
	for i := range n {
		ps = append(ps, regPkg(fmt.Sprintf("p%03d", i), version, registry, digest))
	}
	return ps
}

func TestSourceChanges(t *testing.T) {
	a := func(version, registry, digest string) *lockfile.Lockfile {
		return npmFile(regPkg("a", version, registry, digest), regPkg("z", "1.0.0", npmjs, "zz"))
	}
	cases := []struct {
		name          string
		before, after *lockfile.Lockfile
		want          []SourceChange // of all changes, in order
		changes       int
	}{
		{"nothing", a("1.0.0", npmjs, "aa"), a("1.0.0", npmjs, "aa"), nil, 0},
		{"another name of the public registry", a("1.0.0", yarn, "aa"), a("1.0.0", npmjs, "aa"), nil, 0},
		{"lockfile no longer says where", a("1.0.0", corp, "aa"), a("1.0.0", "", "aa"), nil, 0},
		{"lockfile now says the public registry", a("1.0.0", "", "aa"), a("1.0.0", npmjs, "aa"), nil, 0},
		{"digest only", a("1.0.0", npmjs, "aa"), a("1.0.0", npmjs, "bb"), []SourceChange{{Version: "1.0.0", DigestChanged: true}}, 1},
		{"digest dropped", a("1.0.0", npmjs, "aa"), a("1.0.0", npmjs, ""), nil, 0},
		{"host only", a("1.0.0", npmjs, "aa"), a("1.0.0", evil, "aa"), []SourceChange{{Version: "1.0.0", From: []string{npmjs}, To: evil, NewHost: true, once: true}}, 1},
		{"host and digest", a("1.0.0", npmjs, "aa"), a("1.0.0", evil, "bb"), []SourceChange{{Version: "1.0.0", From: []string{npmjs}, To: evil, NewHost: true, DigestChanged: true}}, 1},
		{"from private to public", a("1.0.0", corp, "aa"), a("1.0.0", npmjs, "bb"), []SourceChange{{Version: "1.0.0", From: []string{corp}, To: npmjs, DigestChanged: true}}, 1},
		{"private registry appears from nowhere", a("1.0.0", "", "aa"), a("1.0.0", evil, ""), []SourceChange{{Version: "1.0.0", To: evil, NewHost: true}}, 1},
		{"upgrade on the public registry", a("1.0.0", npmjs, "aa"), a("1.0.1", npmjs, "bb"), nil, 1},
		{"upgrade from a new host", a("1.0.0", npmjs, "aa"), a("1.0.1", evil, "bb"), []SourceChange{{Version: "1.0.1", To: evil, NewHost: true}}, 1},
		{"upgrade from the host used before", a("1.0.0", corp, "aa"), a("1.0.1", corp, "bb"), nil, 1},
		{"everything on one private registry", npmFile(many(50, corp, "1.0.0", "aa")...), npmFile(many(60, corp, "1.1.0", "bb")...), nil, 60},
		{"new lockfile on a private registry", npmFile(), npmFile(many(50, corp, "1.0.0", "aa")...), []SourceChange{{Version: "1.0.0", To: corp, NewHost: true, Others: 49, once: true}}, 50},
		{"move to a mirror", npmFile(many(50, npmjs, "1.0.0", "aa")...), npmFile(many(50, corp, "1.0.0", "aa")...), []SourceChange{{Version: "1.0.0", From: []string{npmjs}, To: corp, NewHost: true, Others: 49, once: true}}, 1},
		{"two new packages from a new host", a("1.0.0", npmjs, "aa"), npmFile(append(many(2, evil, "1.0.0", ""), a("1.0.0", npmjs, "aa").Packages...)...),
			[]SourceChange{{Version: "1.0.0", To: evil, NewHost: true}, {Version: "1.0.0", To: evil, NewHost: true}}, 2},
		{"many new packages from a new host", a("1.0.0", npmjs, "aa"), npmFile(append(many(20, evil, "1.0.0", ""), a("1.0.0", npmjs, "aa").Packages...)...),
			[]SourceChange{{Version: "1.0.0", To: evil, NewHost: true, Others: 19, once: true}}, 20},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			changes := Compute(c.before, c.after)
			var got []SourceChange
			for _, ch := range changes {
				for _, s := range ch.Sources {
					if len(s.OtherChanges) != s.Others {
						t.Errorf("%d other changes, want %d", len(s.OtherChanges), s.Others)
					}
					s.OtherChanges = nil
					got = append(got, s)
				}
			}
			if len(changes) != c.changes || !reflect.DeepEqual(got, c.want) {
				t.Errorf("%d changes with %+v\nwant %d with %+v", len(changes), got, c.changes, c.want)
			}
		})
	}
}

// One tampered package stands out in a move to a mirror.
func TestSourceChangeInMove(t *testing.T) {
	after := many(50, corp, "1.0.0", "aa")
	after[30].Digests = []lockfile.Digest{{Algo: "sha512", Value: "bb"}}
	changes := Compute(npmFile(many(50, npmjs, "1.0.0", "aa")...), npmFile(after...))
	if len(changes) != 2 || changes[0].Sources[0].Others != 48 || changes[1].Name != "p030" || !changes[1].Sources[0].DigestChanged {
		t.Errorf("changes %+v", changes)
	}
	if changes[0].Kind != Changed {
		t.Errorf("kind %s", changes[0].Kind)
	}
}

// A second copy from another host is not hidden by the first.
func TestSourceChangeNestedCopy(t *testing.T) {
	p := regPkg("a", "1.0.0", npmjs, "aa")
	q := p
	q.Registries = []string{npmjs, evil}
	changes := Compute(npmFile(p), npmFile(q))
	if len(changes) != 1 || len(changes[0].Sources) != 1 || changes[0].Sources[0].To != evil {
		t.Errorf("changes %+v", changes)
	}
}

// An index named in requirements.txt is one line, and one report.
func TestSourceChangeRequirements(t *testing.T) {
	req := func(index string, versions ...string) *lockfile.Lockfile {
		lf := &lockfile.Lockfile{Format: lockfile.FormatRequirements, Ecosystem: lockfile.PyPI}
		for i, v := range versions {
			lf.Packages = append(lf.Packages, regPkg(string(rune('a'+i)), v, index, ""))
		}
		return lf
	}
	const pypi, other = "https://pypi.org/simple", "https://pip.example/simple"
	changes := Compute(req(pypi, "1", "1", "1"), req(other, "1", "2", "1"))
	if len(changes) != 1 || changes[0].Name != "b" || len(changes[0].Sources) != 1 || changes[0].Sources[0].Others != 2 {
		t.Errorf("index added: %+v", changes)
	}
	if changes := Compute(req(other, "1", "1"), req(other, "2", "2")); len(changes) != 2 || changes[0].Sources != nil || changes[1].Sources != nil {
		t.Errorf("index used before: %+v", changes)
	}
}

func TestRepositoryChanges(t *testing.T) {
	file := func(version string, repos ...string) *lockfile.Lockfile {
		return &lockfile.Lockfile{Format: lockfile.FormatComposer, Ecosystem: lockfile.Packagist, Packages: []lockfile.Package{{Name: "a/a", Version: version, Repositories: repos}}}
	}
	const ours, fork = "https://github.com/a/a", "https://github.com/b/a"
	for name, c := range map[string]struct {
		before, after *lockfile.Lockfile
		want          []SourceChange
	}{
		"same":                {file("1", ours), file("2", ours), nil},
		"moved":               {file("1", ours), file("1", fork), []SourceChange{{Version: "1", From: []string{ours}, To: fork}}},
		"upgrade from a fork": {file("1", ours), file("2", fork), []SourceChange{{Version: "2", From: []string{ours}, To: fork}}},
		"only the archive":    {file("1", ours), file("2", ours, fork), []SourceChange{{Version: "2", From: []string{ours}, To: fork}}},
		"not said before":     {file("1"), file("2", ours), nil},
		"not said now":        {file("1", ours), file("2"), nil},
	} {
		changes := Compute(c.before, c.after)
		var got []SourceChange
		for _, ch := range changes {
			got = append(got, ch.Sources...)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}
