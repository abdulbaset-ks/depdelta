package diff

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

func TestCompareVersions(t *testing.T) {
	less := [][2]string{
		{"v1.2.3", "v1.2.4-0.20230101000000-abcdef123456"},
		{"v1.2.4-0.20230101000000-abcdef123456", "v1.2.4"},
		{"v1.2.4-0.20230101000000-abcdef123456", "v1.2.4-0.20230202000000-123456abcdef"},
		{"v1.2.4-0.20230101000000-abcdef123456", "v1.2.4-rc.1"},
		{"v1.2.4-rc.1", "v1.2.4-rc.1.0.20230101000000-abcdef123456"},
		{"1.0.0", "1.0.1"},
		{"1.2.9", "1.10.0"},
		{"1.0.0-rc.1", "1.0.0"},
		{"1.0.0-alpha", "1.0.0-beta"},
		{"1.0.0-beta.2", "1.0.0-beta.10"},
		{"1.0rc1", "1.0"},
		{"1.0", "1.0.post1"},
		{"1.0", "1.0.1"},
		{"1.0.dev1", "1.0a1"},
		{"v0.17.0", "v0.33.0"},
		{"v0.0.0-20230101000000-abcdef123456", "v0.0.0-20240101000000-abcdef123456"},
		{"v0.0.0-20240101000000-abcdef123456", "v0.1.0"},
		{"2.0.0", "10.0.0"},
		{"2026.1.1", "2026.11.20"},
		{"4.17.20", "4.17.21"},
		// Maven and Composer qualifiers.
		{"6.0.0-M3", "6.0.0-RC1"},
		{"1.0.0-milestone1", "1.0.0-rc1"},
		{"1.0.0-beta2", "1.0.0-M1"},
		{"1.0", "1.0-sp1"},
		{"1.0.0", "1.0.0-p1"},
		{"5.4.0.Final", "5.4.1.Final"},
		{"7.1.3", "7.1.3.1"},
	}
	for _, c := range less {
		if CompareVersions(c[0], c[1]) != -1 || CompareVersions(c[1], c[0]) != 1 {
			t.Errorf("expected %s < %s", c[0], c[1])
		}
	}
	equal := [][2]string{{"1.0.0", "v1.0.0"}, {"1.0.0+build1", "1.0.0+build2"}, {"1.01", "1.1"},
		{"5.4.0.Final", "5.4.0"}, {"2.0.0.RELEASE", "2.0.0"}, {"1.0.0-ga", "1.0.0"}, {"1.0", "1.0.0"},
		{"1.0.0-cr1", "1.0.0-rc1"}}
	for _, c := range equal {
		if CompareVersions(c[0], c[1]) != 0 {
			t.Errorf("expected %s == %s", c[0], c[1])
		}
	}
}

func TestIsMajorBump(t *testing.T) {
	cases := map[[2]string]bool{
		{"1.2.3", "2.0.0"}:   true,
		{"1.2.3", "1.9.0"}:   false,
		{"0.2.0", "0.3.0"}:   true,
		{"0.2.0", "0.2.5"}:   false,
		{"0.0.1", "0.0.2"}:   true,
		{"v1.9.0", "v1.9.1"}: false,
		{"3.2.10", "4.2.17"}: true,
		{"2.0.0", "1.0.0"}:   false,
		{"abc", "def"}:       false,
	}
	for in, want := range cases {
		if got := IsMajorBump(in[0], in[1]); got != want {
			t.Errorf("IsMajorBump(%s, %s) = %v, want %v", in[0], in[1], got, want)
		}
	}
}

func lf(pkgs ...string) *lockfile.Lockfile {
	l := &lockfile.Lockfile{Ecosystem: lockfile.Npm}
	for i := 0; i < len(pkgs); i += 2 {
		l.Packages = append(l.Packages, lockfile.Package{Name: pkgs[i], Version: pkgs[i+1], Ecosystem: lockfile.Npm})
	}
	return l
}

func TestCompute(t *testing.T) {
	before := lf("a", "1.0.0", "b", "2.0.0", "c", "1.0.0", "d", "1.0.0", "e", "3.0.0", "same", "1.0.0", "multi", "1.0.0")
	after := lf("a", "1.1.0", "b", "1.9.0", "d", "1.0.0", "d", "2.0.0", "e", "3.0.0", "f", "0.1.0", "same", "1.0.0", "multi", "1.0.0", "multi", "0.9.0")
	got := map[string]Change{}
	for _, c := range Compute(before, after) {
		got[c.Name] = c
	}
	want := map[string]Kind{"a": Upgraded, "b": Downgraded, "c": Removed, "d": Upgraded, "f": Added, "multi": Changed}
	if len(got) != len(want) {
		t.Fatalf("got %d changes, want %d: %+v", len(got), len(want), got)
	}
	for name, k := range want {
		if got[name].Kind != k {
			t.Errorf("%s: kind = %s, want %s", name, got[name].Kind, k)
		}
	}
	d := got["d"]
	if !reflect.DeepEqual(d.To, []string{"2.0.0", "1.0.0"}) || len(d.New) != 1 || d.New[0].Version != "2.0.0" || len(d.Gone) != 0 {
		t.Errorf("d = %+v", d)
	}
	if c := got["c"]; len(c.Gone) != 1 || len(c.To) != 0 {
		t.Errorf("c = %+v", c)
	}
}

func TestComputeFixtures(t *testing.T) {
	read := func(rel string) *lockfile.Lockfile {
		p := filepath.Join("..", "..", "testdata", filepath.FromSlash(rel))
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		f, _ := lockfile.Detect(p)
		l, err := lockfile.Parse(p, f, data)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	changes := Compute(read("npm/old/package-lock.json"), read("npm/new/package-lock.json"))
	kinds := map[string]Kind{}
	for _, c := range changes {
		kinds[c.Name] = c.Kind
	}
	for name, k := range map[string]Kind{"lodash": Upgraded, "minimist": Removed, "express": Added, "esbuild": Added} {
		if kinds[name] != k {
			t.Errorf("%s: %s, want %s", name, kinds[name], k)
		}
	}
	if _, ok := kinds["string-width"]; ok {
		t.Error("string-width is unchanged and must not be reported")
	}
}

func TestComputeNonRegistryIsChanged(t *testing.T) {
	git := func(commit string) lockfile.Package {
		return lockfile.Package{Name: "tool", Version: commit, Source: "git+https://github.com/acme/tool#" + commit}
	}
	reg := lockfile.Package{Name: "tool", Version: "1.0.0"}
	cases := []struct {
		name          string
		before, after []lockfile.Package
		want          Kind
	}{
		{"registry to git", []lockfile.Package{reg}, []lockfile.Package{git("abcdef1")}, Changed},
		{"git to registry", []lockfile.Package{git("abcdef1")}, []lockfile.Package{reg}, Changed},
		// Hex commits would otherwise compare as numbers.
		{"commit to commit", []lockfile.Package{git("1111111")}, []lockfile.Package{git("2222222")}, Changed},
		{"added", nil, []lockfile.Package{git("abcdef1")}, Added},
		{"removed", []lockfile.Package{git("abcdef1")}, nil, Removed},
		{"registry upgrade", []lockfile.Package{reg}, []lockfile.Package{{Name: "tool", Version: "1.1.0"}}, Upgraded},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Compute(&lockfile.Lockfile{Ecosystem: lockfile.Npm, Packages: c.before}, &lockfile.Lockfile{Ecosystem: lockfile.Npm, Packages: c.after})
			if len(got) != 1 || got[0].Kind != c.want {
				t.Errorf("got %+v, want one %s change", got, c.want)
			}
		})
	}
}
