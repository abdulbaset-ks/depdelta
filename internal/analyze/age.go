package analyze

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/module"

	"github.com/abdulbaset-ks/depdelta/internal/depsdev"
	"github.com/abdulbaset-ks/depdelta/internal/httpx"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// ageCheck judges how old new versions are, and remembers the ones whose
// publish date nobody could tell.
type ageCheck struct {
	minAge    time.Duration
	now       time.Time
	meta      map[string]depsdev.Info
	inspected map[string]*scanned
	// undated are versions without a date that are not flagged; failed are
	// those among them that deps.dev gave an error for.
	undated, failed []string
}

// check sets the publish date of a new registry version and reports whether
// it is recent. older is the version it replaces, if any.
//
// A public version deps.dev does not know yet is flagged as recent: deps.dev
// indexes new releases within hours or days, so it is most likely a very new
// one, just what the flag is for. A version is public when the registry
// answered for it during code inspection, or, if that did not run, when
// deps.dev knows the version it replaces. For any other version without a
// date (private packages, ecosystems deps.dev does not cover) nothing can be
// said, which a note in the report does.
func (a *ageCheck) check(v *VersionInfo, p, older lockfile.Package) (recent bool) {
	if a.meta == nil {
		return false
	}
	info, scan := a.meta[depsdev.Key(p)], a.inspected[pkgKey(p)]
	date := info.PublishedAt
	if date.IsZero() && scan != nil {
		date = scan.publishedAt
	}
	if !date.IsZero() {
		t := date.UTC()
		v.PublishedAt = &t
		return a.minAge > 0 && a.now.Sub(t) < a.minAge
	}
	if a.minAge <= 0 {
		return false
	}
	name := p.Name + " " + p.Version
	_, known := a.meta[depsdev.Key(p)]
	switch {
	case info.Failed:
		a.failed = addOnce(a.failed, name)
	case !known && a.public(p, older, scan):
		return true
	default:
		a.undated = addOnce(a.undated, name)
	}
	return false
}

func (a *ageCheck) public(p, older lockfile.Package, scan *scanned) bool {
	switch {
	case scan != nil && scan.known:
		return true
	case scan != nil && errors.Is(scan.err, httpx.ErrNotFound):
		return false
	case older.Version == "" || older.Source != "":
		return false
	case p.Ecosystem == lockfile.Go && module.IsPseudoVersion(p.Version):
		return false // a commit without a release, which deps.dev may never list
	}
	old, ok := a.meta[depsdev.Key(older)]
	return ok && !old.Failed
}

// notes names the versions whose age is unknown.
func (a *ageCheck) notes() []string {
	var out []string
	if len(a.undated) > 0 {
		out = append(out, fmt.Sprintf("the publish date of %s is unknown (a private package, or one deps.dev has no date for), so nothing says whether it is recent", nameSome(a.undated)))
	}
	if len(a.failed) > 0 {
		out = append(out, fmt.Sprintf("the publish date of %s could not be looked up, so nothing says whether it is recent", nameSome(a.failed)))
	}
	return out
}

// addOnce adds a name that is not listed yet: a version can be new in several
// lockfiles.
func addOnce(names []string, name string) []string {
	if slices.Contains(names, name) {
		return names
	}
	return append(names, name)
}

// nameSome lists the first few names and counts the rest.
func nameSome(names []string) string {
	const most = 5
	if n := len(names) - most; n > 0 {
		names = append(append([]string(nil), names[:most]...), fmt.Sprintf("%d more", n))
	}
	if n := len(names) - 1; n > 0 {
		return strings.Join(names[:n], ", ") + " and " + names[n]
	}
	return names[0]
}
