package analyze

import (
	"reflect"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/depsdev"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// The metadata of every new version counts, each compared with the closest
// older version.
func TestMetadataOfEveryNewVersion(t *testing.T) {
	pkg := func(v string) lockfile.Package {
		return lockfile.Package{Name: "p", Version: v, Ecosystem: lockfile.Npm}
	}
	old, meta := now.AddDate(-1, 0, 0), map[string]depsdev.Info{}
	set := func(v, license string, at time.Time, deprecated bool) {
		meta[depsdev.Key(pkg(v))] = depsdev.Info{Licenses: []string{license}, PublishedAt: at, Deprecated: deprecated}
	}
	set("1.0.0", "MIT", old, false)
	set("2.0.0", "Apache-2.0", old, false)
	set("1.0.1", "GPL-3.0-only", now.Add(-time.Hour), true)
	set("2.0.1", "Apache-2.0", old, false)
	w := work{change: diff.Change{Name: "p", Ecosystem: lockfile.Npm, Kind: diff.Changed, From: []string{"2.0.0", "1.0.0"}, To: []string{"2.0.1", "1.0.1"},
		New: []lockfile.Package{pkg("2.0.1"), pkg("1.0.1")}, Gone: []lockfile.Package{pkg("2.0.0"), pkg("1.0.0")}}}
	c := Change{Name: "p", To: w.change.To}
	enrich(&c, w, meta, &ageCheck{minAge: 72 * time.Hour, now: now, meta: meta})
	if want := []Flag{FlagRecent, FlagLicenseChanged, FlagDeprecated}; !reflect.DeepEqual(c.Flags, want) {
		t.Errorf("flags %v, want %v", c.Flags, want)
	}
	if c.License != "Apache-2.0" || c.PreviousLicense != "" || !c.PublishedAt.Equal(old) {
		t.Errorf("the change itself must describe the newest version: %+v", c)
	}
	if len(c.Versions) != 2 || len(c.Versions[0].Flags) != 0 || len(c.Versions[1].Flags) != 3 || c.Versions[1].PreviousLicense != "MIT" {
		t.Errorf("versions %+v", c.Versions)
	}

	r := &Result{Files: []File{{Changes: []Change{c}}}}
	r.ApplyLicensePolicy(LicensePolicy{Deny: []string{"GPL-3.0-only"}})
	if c = r.Files[0].Changes[0]; !c.HasFlag(FlagLicenseDenied) || c.Versions[0].HasFlag(FlagLicenseDenied) || !c.Versions[1].HasFlag(FlagLicenseDenied) {
		t.Errorf("denied license of the older version: %+v", c)
	}
}
