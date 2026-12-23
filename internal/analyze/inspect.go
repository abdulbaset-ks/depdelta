package analyze

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/httpx"
	"github.com/abdulbaset-ks/depdelta/internal/inspect"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/registry"
)

// defaultMaxInspect bounds downloads for very large changes, such as a
// lockfile regenerated from scratch.
const defaultMaxInspect = 200

// maxInspectTime bounds the download and inspection of one package version.
var maxInspectTime = 3 * time.Minute

// maxEvidence is how many findings a report shows per change.
const maxEvidence = 5

// NotInspected names a new version that was not inspected, or not fully,
// and why. A change that has one is never clean.
type NotInspected struct {
	Version string   `json:"version"`
	Reasons []string `json:"reasons"`
	// NotFound is true when the registry does not know the version, which
	// is normal for a private package. It is reported, but does not fail
	// the malicious-code and suspicious-code gates.
	NotFound bool `json:"not_found,omitempty"`
}

// scannedArchive is the inspection of one archive of a package version.
type scannedArchive struct {
	name, platform string
	findings       []inspect.Finding
	missed         []string
}

// scanned is the inspection of one package version.
type scanned struct {
	archives           []scannedArchive
	missed             []string // what was not inspected, over all archives
	publisher          string
	provenance         bool
	wheels, wheelsRead int
	known              bool      // the registry has this version
	publishedAt        time.Time // when the registry says so (PyPI)
	err                error     // nothing could be inspected
}

// inspectHook lets tests make a step of the inspection fail.
var inspectHook func(step string)

// errInspectorFailed marks a package version the inspector could not
// handle. depdelta reports it and carries on without that inspection.
var errInspectorFailed = errors.New("the code inspector failed")

func pkgKey(p lockfile.Package) string {
	return string(p.Ecosystem) + "\x00" + p.Name + "@" + p.Version
}

func inspectable(e lockfile.Ecosystem) bool {
	return e == lockfile.Npm || e == lockfile.PyPI || e == lockfile.CratesIO
}

// newVersionsOf lists the registry versions a change brings in, newest
// first. A package from git, a URL or a path is never downloaded from the
// registry: the registry package of that name is other code.
func newVersionsOf(w work) []lockfile.Package {
	news := fromRegistry(w.change.New)
	sort.SliceStable(news, func(i, j int) bool { return diff.CompareVersions(news[i].Version, news[j].Version) > 0 })
	return news
}

// replacedBy is the version to compare a new version with, so that behavior
// the package always had is not reported: the newest registry version from
// before the change that is not newer, or else the newest one.
func replacedBy(w work, p lockfile.Package) (lockfile.Package, bool) {
	return closestOlder(fromRegistry(w.before()), p)
}

// closestOlder picks the newest of olds that is not newer than p, or else
// the newest one.
func closestOlder(olds []lockfile.Package, p lockfile.Package) (lockfile.Package, bool) {
	var best, newest lockfile.Package
	for _, old := range olds {
		if newest.Version == "" || diff.CompareVersions(old.Version, newest.Version) > 0 {
			newest = old
		}
		if diff.CompareVersions(old.Version, p.Version) <= 0 && (best.Version == "" || diff.CompareVersions(old.Version, best.Version) > 0) {
			best = old
		}
	}
	if best.Version == "" {
		best = newest
	}
	return best, best.Version != ""
}

// inspectAll downloads and scans every new version of each change, and those
// of the versions they replace that can make a difference to the verdict. Of
// the others only the publishing details are looked up. New versions over the
// limit are missing from the result.
func inspectAll(ctx context.Context, reg *registry.Client, all []work, limit int) (map[string]*scanned, []string) {
	if limit <= 0 {
		limit = defaultMaxInspect
	}
	var queue []lockfile.Package
	seen := map[string]bool{}
	add := func(p lockfile.Package) {
		if k := pkgKey(p); !seen[k] {
			seen[k] = true
			queue = append(queue, p)
		}
	}
	replaces := map[string][]lockfile.Package{} // by new version
	isNew, covered := map[string]bool{}, 0
	for _, w := range all {
		if !inspectable(w.change.Ecosystem) {
			continue
		}
		for _, p := range newVersionsOf(w) {
			if k := pkgKey(p); !isNew[k] {
				isNew[k] = true
				if covered >= limit {
					continue
				}
				covered++
				add(p)
			} else if !seen[k] {
				continue // over the limit in another lockfile too
			}
			if old, ok := replacedBy(w, p); ok {
				add(old)
				replaces[pkgKey(p)] = append(replaces[pkgKey(p)], old)
			}
		}
	}

	out := make(map[string]*scanned, len(queue))
	var mu sync.Mutex // guards out and started
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	started := map[string]bool{} // versions whose archives are read
	var start func(p lockfile.Package)
	start = func(p lockfile.Package) {
		k := pkgKey(p)
		mu.Lock()
		defer mu.Unlock()
		if started[k] {
			return
		}
		started[k] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			s := scanOne(ctx, reg, p)
			<-sem
			mu.Lock()
			out[k] = s
			mu.Unlock()
			if s.needsBaseline() {
				for _, old := range replaces[k] {
					start(old)
				}
			}
		}()
	}
	for _, p := range queue {
		if isNew[pkgKey(p)] {
			start(p)
		}
	}
	wg.Wait()
	// Who published the versions that were not needed.
	for _, p := range queue {
		if k := pkgKey(p); !started[k] && p.Ecosystem == lockfile.Npm {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				s := describeOne(ctx, reg, p)
				mu.Lock()
				out[k] = s
				mu.Unlock()
			}()
		}
	}
	wg.Wait()

	var notes []string
	if len(isNew) > covered {
		notes = append(notes, fmt.Sprintf("code inspection covered %d of %d new package versions (limit %d)", covered, len(isNew), limit))
	}
	failed, crashed, unknown, altered := 0, 0, 0, 0
	var partial []string
	for _, p := range queue {
		s := out[pkgKey(p)]
		switch {
		case s == nil: // a replaced version that was not needed
		case errors.Is(s.err, context.Canceled):
		case errors.Is(s.err, errInspectorFailed):
			crashed++
		case errors.Is(s.err, httpx.ErrNotFound):
			unknown++
		case errors.Is(s.err, registry.ErrDigest):
			altered++
		case s.err != nil:
			failed++
		case s.wheelsRead < s.wheels && isNew[pkgKey(p)]:
			partial = append(partial, fmt.Sprintf("%s %s (%d of %d)", p.Name, p.Version, s.wheelsRead, s.wheels))
		}
	}
	if crashed > 0 {
		notes = append(notes, fmt.Sprintf("the code inspector failed on %d package versions, which were not inspected; please report this", crashed))
	}
	if altered > 0 {
		notes = append(notes, fmt.Sprintf("the archives of %d package versions do not match the registry's digest and were not inspected", altered))
	}
	if unknown > 0 {
		notes = append(notes, fmt.Sprintf("%d package versions are not in the registry, such as private packages, and were not inspected", unknown))
	}
	if failed > 0 {
		notes = append(notes, fmt.Sprintf("%d package versions could not be downloaded for code inspection", failed))
	}
	if len(partial) > 0 {
		if n := len(partial) - 5; n > 0 {
			partial = append(partial[:5], fmt.Sprintf("and %d more", n))
		}
		notes = append(notes, "there was no time to inspect every wheel of PyPI releases with many: "+strings.Join(partial, ", "))
	}
	return out, notes
}

// needsBaseline reports whether the version this one replaces can make a
// difference to the verdict.
func (s *scanned) needsBaseline() bool {
	for _, a := range s.archives {
		if inspect.NeedsBaseline(a.findings) {
			return true
		}
	}
	return false
}

// describeOne looks up a version without reading its archives.
func describeOne(ctx context.Context, reg *registry.Client, p lockfile.Package) *scanned {
	ctx, cancel := context.WithTimeout(ctx, maxInspectTime)
	defer cancel()
	rel, err := reg.Describe(ctx, p)
	if err != nil {
		return &scanned{err: err}
	}
	return &scanned{publisher: rel.Publisher, provenance: rel.Provenance, known: rel.Listed, publishedAt: rel.PublishedAt}
}

func scanOne(ctx context.Context, reg *registry.Client, p lockfile.Package) (s *scanned) {
	defer func() {
		if r := recover(); r != nil {
			s = &scanned{err: fmt.Errorf("%w: %v", errInspectorFailed, r)}
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, maxInspectTime)
	defer cancel()
	read, known := map[string]scannedArchive{}, &inspect.Known{}
	rel, err := reg.Fetch(ctx, p, func(a registry.Archive, r io.Reader) {
		read[a.Name] = scanArchive(ctx, p.Ecosystem, a, r, known)
	})
	if err != nil {
		return &scanned{err: err}
	}
	s = &scanned{publisher: rel.Publisher, provenance: rel.Provenance, wheels: rel.Wheels, wheelsRead: rel.WheelsRead,
		known: rel.Listed, publishedAt: rel.PublishedAt}
	var failure error
	for _, a := range rel.Archives {
		missed := read[a.Name].missed
		if a.Err != nil {
			// Whatever was found is not known to be in the real archive.
			if !errors.Is(failure, registry.ErrDigest) {
				failure = a.Err
			}
			missed = []string{reasonFor(a.Err)}
		} else {
			s.archives = append(s.archives, read[a.Name])
		}
		for _, m := range missed {
			if len(rel.Archives) > 1 {
				m = a.Name + ": " + m
			}
			s.missed = append(s.missed, inspect.Shorten(m))
		}
	}
	if len(s.archives) == 0 {
		return &scanned{err: failure, missed: s.missed, known: s.known, publishedAt: s.publishedAt}
	}
	return s
}

// scanArchive inspects an archive while it downloads. Its result must not be
// used before the archive's digest is verified.
func scanArchive(ctx context.Context, eco lockfile.Ecosystem, a registry.Archive, r io.Reader, known *inspect.Known) scannedArchive {
	out := scannedArchive{name: a.Name, platform: a.Platform}
	var c *inspect.Contents
	if ra, ok := r.(registry.Ranged); ok {
		c = inspect.ReadZip(ra, ra.Size(), eco, inspect.DefaultLimits)
	} else if a.Zip {
		zr, size, done, err := bufferZip(r)
		if err != nil {
			out.missed = []string{reasonFor(err)}
			return out
		}
		defer done()
		c = inspect.ReadZip(zr, size, eco, inspect.DefaultLimits)
	} else {
		c = inspect.ReadTar(r, eco, inspect.DefaultLimits)
		// Finish the download first: the server may not wait for the scan.
		_, _ = io.Copy(io.Discard, r)
	}
	if inspectHook != nil {
		inspectHook("scan")
	}
	if a.Zip { // the wheels of a release mostly hold the same files
		c.Known = known
	}
	out.findings, out.missed = inspect.Inspect(ctx, c)
	c.Release()
	return out
}

// reasonFor says in plain words why a version or archive was not inspected.
func reasonFor(err error) string {
	switch {
	case errors.Is(err, errInspectorFailed):
		return "the code inspector failed"
	case errors.Is(err, httpx.ErrTooLarge):
		return fmt.Sprintf("the archive is larger than %d MB", registry.MaxArchive>>20)
	case errors.Is(err, httpx.ErrNotFound):
		return "not found in the registry (a private package?)"
	case errors.Is(err, registry.ErrDigest), errors.Is(err, registry.ErrFormat), errors.Is(err, registry.ErrMissing):
		return "the archive " + err.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Sprintf("downloading and inspecting it took longer than %v", maxInspectTime)
	case errors.Is(err, context.Canceled):
		return "the run was canceled"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err // the cause, without the long address
	}
	return "download failed: " + err.Error()
}

// baseline is what the replaced version's archive for the same platform
// does. When it had none, it is what the version does in any archive.
func (s *scanned) baseline(platform string) []inspect.Finding {
	var same, all []inspect.Finding
	found := false
	for _, a := range s.archives {
		all = append(all, a.findings...)
		if a.platform == platform {
			same, found = append(same, a.findings...), true
		}
	}
	if found {
		return same
	}
	return all
}

// judge compares each archive of a version with the version it replaces and
// returns the worst verdict.
func judge(s, prev *scanned) inspect.Verdict {
	var worst inspect.Verdict
	hasSource := false
	for _, a := range s.archives {
		var v inspect.Verdict
		if prev != nil {
			v = inspect.Compare(prev.baseline(a.platform), a.findings)
		} else {
			v = inspect.Assess(a.findings)
		}
		if v.Level > worst.Level {
			if hasSource {
				v.Reasons = append(v.Reasons, "found in "+a.name+", not in the source archive")
			}
			worst = v
		}
		hasSource = hasSource || a.platform == registry.Source
	}
	return worst
}

// maxReasons bounds what a report lists per version that was not fully
// inspected.
const maxReasons = 3

// notInspected describes a version that was not, or not fully, inspected.
func notInspected(version string, reasons ...string) NotInspected {
	if n := len(reasons) - maxReasons; n > 0 {
		reasons = append(append([]string(nil), reasons[:maxReasons]...), fmt.Sprintf("and %d more", n))
	}
	return NotInspected{Version: version, Reasons: reasons}
}

// applyInspection records the verdict, what was not inspected and publishing
// changes on out. It reports false if the inspector failed; then every new
// version counts as not inspected.
func applyInspection(out *Change, w work, inspected map[string]*scanned) (ok bool) {
	if !inspectable(w.change.Ecosystem) {
		return true
	}
	news := newVersionsOf(w)
	saved := *out
	defer func() {
		if r := recover(); r != nil {
			*out = saved
			for _, p := range news {
				out.NotInspected = append(out.NotInspected, notInspected(p.Version, reasonFor(errInspectorFailed)))
			}
			ok = false
		}
	}()
	for i, p := range news {
		s := inspected[pkgKey(p)]
		switch {
		case s == nil:
			out.NotInspected = append(out.NotInspected, notInspected(p.Version, "the change adds more new package versions than depdelta inspects in one run"))
			continue
		case s.err != nil:
			reasons := s.missed
			if len(reasons) == 0 {
				reasons = []string{inspect.Shorten(reasonFor(s.err))}
			}
			n := notInspected(p.Version, reasons...)
			n.NotFound = errors.Is(s.err, httpx.ErrNotFound)
			out.NotInspected = append(out.NotInspected, n)
			continue
		case len(s.missed) > 0:
			out.NotInspected = append(out.NotInspected, notInspected(p.Version, s.missed...))
		}
		var prev *scanned
		if old, ok := replacedBy(w, p); ok {
			if o := inspected[pkgKey(old)]; o != nil && o.err == nil {
				prev = o
			}
		}
		if inspectHook != nil {
			inspectHook("verdict")
		}
		if v := judge(s, prev); v.Level != inspect.Clean && (out.Inspection == nil || v.Level > out.Inspection.Level) {
			out.Inspection = &Inspection{Level: v.Level, Version: p.Version, Reasons: v.Reasons, Findings: evidence(v.Findings)}
		}
		if i == 0 {
			applyPublisher(out, s, prev)
		}
	}
	return true
}

// applyPublisher records who published the newest version, and what changed
// about how it was published.
func applyPublisher(out *Change, s, prev *scanned) {
	out.Publisher = s.publisher
	if prev == nil {
		return
	}
	if prev.publisher != s.publisher {
		out.PreviousPublisher = prev.publisher
	}
	if prev.publisher != "" && s.publisher != "" && prev.publisher != s.publisher {
		out.Flags = append(out.Flags, FlagNewPublisher)
	}
	if prev.provenance && !s.provenance {
		out.Flags = append(out.Flags, FlagProvenanceLost)
	}
}

// evidence picks the most telling findings: install-time code first, then
// the rarer behaviors, and leaves out the commonplace ones.
func evidence(fs []inspect.Finding) []inspect.Finding {
	weight := map[inspect.Rule]int{
		inspect.RuleNetwork: 1, inspect.RuleExec: 1, inspect.RuleDynamicCode: 1, inspect.RuleDecode: 1, inspect.RuleBinary: 1,
	}
	sorted := append([]inspect.Finding(nil), fs...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.InstallTime != b.InstallTime {
			return a.InstallTime
		}
		return weight[a.Rule] < weight[b.Rule]
	})
	var out []inspect.Finding
	seen := map[inspect.Rule]bool{}
	for _, f := range sorted {
		if len(out) == maxEvidence {
			break
		}
		if seen[f.Rule] || weight[f.Rule] > 0 && len(out) >= 3 {
			continue
		}
		seen[f.Rule] = true
		out = append(out, f)
	}
	return out
}
