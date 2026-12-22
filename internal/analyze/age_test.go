package analyze

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/depsdev"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/httpx"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

func TestUnknownPublishDate(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	hour := now.Add(-time.Hour)
	pkg := func(eco lockfile.Ecosystem, v string) lockfile.Package {
		return lockfile.Package{Name: "x", Version: v, Ecosystem: eco}
	}
	known := depsdev.Info{PublishedAt: now.AddDate(-1, 0, 0)}
	for name, tc := range map[string]struct {
		eco      lockfile.Ecosystem
		to       string
		new, old *depsdev.Info
		scan     *scanned
		recent   bool
		note     string // part of the note, "" for none
		fails    bool   // counts for --fail-on recent although not flagged
	}{
		"the registry has it":                  {scan: &scanned{known: true}, recent: true},
		"the registry has it, broken archive":  {scan: &scanned{known: true, err: errors.New("x")}, recent: true},
		"the replaced version is public":       {old: &known, recent: true},
		"private":                              {scan: &scanned{err: httpx.ErrNotFound}, note: "x 2.0.0 is unknown"},
		"private fork of a public package":     {old: &known, scan: &scanned{err: httpx.ErrNotFound}, note: "is unknown"},
		"nothing known":                        {note: "is unknown"},
		"deps.dev has it without a date":       {new: &depsdev.Info{}, old: &known, note: "is unknown"},
		"lookup failed":                        {new: &depsdev.Info{Failed: true}, old: &known, note: "could not be looked up", fails: true},
		"date from the registry, new":          {scan: &scanned{known: true, publishedAt: hour}, recent: true},
		"date from the registry, old":          {scan: &scanned{known: true, publishedAt: known.PublishedAt}},
		"lookup failed, date from registry":    {new: &depsdev.Info{Failed: true}, scan: &scanned{publishedAt: known.PublishedAt}},
		"replaced version could not be looked": {old: &depsdev.Info{Failed: true}, note: "is unknown"},
		"Go commit without a release":          {eco: lockfile.Go, to: "v0.0.0-20261212000000-0123456789ab", old: &known, note: "is unknown"},
	} {
		if tc.eco == "" {
			tc.eco = lockfile.PyPI
		}
		if tc.to == "" {
			tc.to = "2.0.0"
		}
		p, old := pkg(tc.eco, tc.to), pkg(tc.eco, "v0.0.0")
		meta := map[string]depsdev.Info{}
		if tc.new != nil {
			meta[depsdev.Key(p)] = *tc.new
		}
		if tc.old != nil {
			meta[depsdev.Key(old)] = *tc.old
		}
		ages := &ageCheck{minAge: 7 * 24 * time.Hour, now: now, meta: meta, inspected: map[string]*scanned{pkgKey(p): tc.scan}}
		w := work{change: diff.Change{Name: "x", Ecosystem: tc.eco, Kind: diff.Upgraded, From: []string{old.Version}, To: []string{p.Version},
			New: []lockfile.Package{p}, Gone: []lockfile.Package{old}}}
		c := Change{Name: "x", To: w.change.To}
		enrich(&c, w, meta, ages)
		if c.HasFlag(FlagRecent) != tc.recent {
			t.Errorf("%s: flags %v, want recent: %v", name, c.Flags, tc.recent)
		}
		if notes := strings.Join(ages.notes(), "\n"); (notes != "") != (tc.note != "") || !strings.Contains(notes, tc.note) {
			t.Errorf("%s: notes %q, want %q", name, notes, tc.note)
		}
		r := Result{Files: []File{{Path: "l", Changes: []Change{c}}}, AgeUnchecked: ages.failed}
		if v := r.Violations(Policy{Flags: []Flag{FlagRecent}}); (len(v) > 0) != (tc.recent || tc.fails) {
			t.Errorf("%s: violations %q", name, v)
		}
		ages.minAge = 0
		c.Flags, ages.undated, ages.failed = nil, nil, nil
		if enrich(&c, w, meta, ages); slices.Contains(c.Flags, FlagRecent) || len(ages.notes()) > 0 {
			t.Errorf("%s: judged with --min-age 0: %v %q", name, c.Flags, ages.notes())
		}
	}
}
