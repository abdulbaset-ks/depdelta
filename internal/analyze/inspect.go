package analyze

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/inspect"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/registry"
)

// defaultMaxInspect bounds downloads for very large changes, such as a
// lockfile regenerated from scratch.
const defaultMaxInspect = 200

// maxEvidence is how many findings a report shows per change.
const maxEvidence = 5

// scanned is the inspection of one package version.
type scanned struct {
	findings   []inspect.Finding
	publisher  string
	provenance bool
	err        error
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

// newestNew picks the newest registry version a change brings in. A
// package from git, a URL or a path is never downloaded from the registry:
// the registry package of that name is other code.
func newestNew(w work) (lockfile.Package, bool) {
	news := fromRegistry(w.change.New)
	if len(news) == 0 {
		return lockfile.Package{}, false
	}
	best := news[0]
	for _, p := range news[1:] {
		if diff.CompareVersions(p.Version, best.Version) > 0 {
			best = p
		}
	}
	return best, true
}

// registryOld is the version a change replaces, when it came from the
// registry, for comparing inspections and publishers.
func registryOld(w work) (lockfile.Package, bool) {
	old, ok := newestOld(w)
	if !ok || old.Source != "" {
		return lockfile.Package{}, false
	}
	return old, true
}

// inspectAll downloads and scans the new version of each change, and the
// version it replaces, so behavior the package always had is not reported.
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
	candidates, covered := 0, 0
	for _, w := range all {
		if !inspectable(w.change.Ecosystem) {
			continue
		}
		p, ok := newestNew(w)
		if !ok {
			continue
		}
		candidates++
		if covered >= limit {
			continue
		}
		covered++
		add(p)
		if old, ok := registryOld(w); ok {
			add(old)
		}
	}

	out := make(map[string]*scanned, len(queue))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, p := range queue {
		wg.Add(1)
		go func(p lockfile.Package) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			s := scanOne(ctx, reg, p)
			mu.Lock()
			out[pkgKey(p)] = s
			mu.Unlock()
		}(p)
	}
	wg.Wait()

	var notes []string
	if candidates > covered {
		notes = append(notes, fmt.Sprintf("code inspection covered %d of %d changed packages (limit %d)", covered, candidates, limit))
	}
	failed, crashed := 0, 0
	for _, s := range out {
		switch {
		case s.err == nil || errors.Is(s.err, context.Canceled):
		case errors.Is(s.err, errInspectorFailed):
			crashed++
		default:
			failed++
		}
	}
	if crashed > 0 {
		notes = append(notes, fmt.Sprintf("the code inspector failed on %d package versions, which were not inspected; please report this", crashed))
	}
	if failed > 0 {
		notes = append(notes, fmt.Sprintf("%d package versions could not be downloaded for code inspection", failed))
	}
	return out, notes
}

func scanOne(ctx context.Context, reg *registry.Client, p lockfile.Package) (s *scanned) {
	defer func() {
		if r := recover(); r != nil {
			s = &scanned{err: fmt.Errorf("%w: %v", errInspectorFailed, r)}
		}
	}()
	a, err := reg.Fetch(ctx, p)
	if err != nil {
		return &scanned{err: err}
	}
	var files []inspect.File
	if a.Zip {
		files, err = inspect.ReadZip(a.Data, inspect.DefaultLimits)
	} else {
		files, err = inspect.ReadTarGz(a.Data, inspect.DefaultLimits)
	}
	if err != nil && !errors.Is(err, inspect.ErrTooLarge) {
		return &scanned{err: err}
	}
	if inspectHook != nil {
		inspectHook("scan")
	}
	return &scanned{findings: inspect.Scan(files), publisher: a.Publisher, provenance: a.Provenance}
}

// applyInspection records the verdict and publishing changes on out. It
// reports false if the inspector failed, leaving out unchanged.
func applyInspection(out *Change, w work, inspected map[string]*scanned) (ok bool) {
	saved := *out
	defer func() {
		if r := recover(); r != nil {
			*out = saved
			ok = false
		}
	}()
	p, found := newestNew(w)
	if !found {
		return true
	}
	ns := inspected[pkgKey(p)]
	if ns == nil || ns.err != nil {
		return true
	}
	var prev *scanned
	if old, ok := registryOld(w); ok {
		if s := inspected[pkgKey(old)]; s != nil && s.err == nil {
			prev = s
		}
	}
	var v inspect.Verdict
	if inspectHook != nil {
		inspectHook("verdict")
	}
	if prev != nil {
		v = inspect.Compare(prev.findings, ns.findings)
	} else {
		v = inspect.Assess(ns.findings)
	}
	if v.Level != inspect.Clean {
		out.Inspection = &Inspection{Level: v.Level, Reasons: v.Reasons, Findings: evidence(v.Findings)}
	}
	out.Publisher = ns.publisher
	if prev != nil {
		out.PreviousPublisher = prev.publisher
		if prev.publisher != "" && ns.publisher != "" && prev.publisher != ns.publisher {
			out.Flags = append(out.Flags, FlagNewPublisher)
		}
		if prev.provenance && !ns.provenance {
			out.Flags = append(out.Flags, FlagProvenanceLost)
		}
	}
	if out.PreviousPublisher == out.Publisher {
		out.PreviousPublisher = ""
	}
	return true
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
