package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/gitutil"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// loaded is what a run compares.
type loaded struct {
	inputs []analyze.Input
	// notes say what could not be compared as asked.
	notes []string
	// unread are changed lockfiles that could not be parsed.
	unread []string
	// baseCommit is what the change is compared with, empty when two files
	// were given.
	baseCommit string
}

func loadInputs(ctx context.Context, o options, args []string, forced lockfile.Format, env Env) (*loaded, error) {
	if len(args) == 2 && o.base == "" && o.head == "" {
		in, err := loadPair(ctx, args[0], args[1], forced, env)
		return &loaded{inputs: in}, err
	}
	if len(args) > 2 || (len(args) == 2 && o.base == "") {
		return nil, errors.New("give either OLD NEW, or --base REF with optional paths (see --help)")
	}
	if o.head != "" && o.base == "" {
		return nil, errors.New("--head needs --base")
	}
	repo, err := gitutil.Open(ctx, env.Dir)
	if err != nil {
		return nil, err
	}
	base := o.base
	if base == "" {
		base = "HEAD"
	}
	baseCommit, err := repo.Resolve(ctx, base)
	if err != nil {
		return nil, err
	}
	headCommit := ""
	if o.head != "" {
		if headCommit, err = repo.Resolve(ctx, o.head); err != nil {
			return nil, err
		}
	}
	// Compare against the merge base, like "git diff base...head", so changes
	// made on the base branch since are not reported in reverse.
	other := headCommit
	if other == "" {
		other = "HEAD"
	}
	if mb, err := repo.MergeBase(ctx, baseCommit, other); err == nil {
		baseCommit = mb
	}

	l := &loader{loaded: loaded{baseCommit: baseCommit}, repo: repo, head: headCommit, forced: forced}
	named := len(args) > 0
	if !named {
		paths, err := l.changedLockfiles(ctx)
		if err != nil {
			return nil, err
		}
		cands, err := l.loadAll(ctx, paths, false)
		if err != nil {
			return nil, err
		}
		l.compare(cands, pairMigrations(cands), nil)
		return &l.loaded, nil
	}

	var paths []string
	for _, a := range args {
		p := a
		if !filepath.IsAbs(p) {
			p = filepath.Join(env.Dir, p)
		}
		rel, err := repo.Rel(p)
		if err != nil {
			return nil, err
		}
		paths = append(paths, rel)
	}
	cands, err := l.loadAll(ctx, paths, true)
	if err != nil {
		return nil, err
	}
	// A named lockfile that is new may have been moved from a path that was
	// not named.
	var removed []*candidate
	for _, c := range cands {
		if !c.oldExists {
			if removed, err = l.removedLockfiles(ctx, paths); err != nil {
				return nil, err
			}
			break
		}
	}
	l.compare(cands, nil, removed)
	return &l.loaded, nil
}

// candidate is one lockfile path that may have changed.
type candidate struct {
	path                 string
	format               lockfile.Format
	old, new             *lockfile.Lockfile // empty lockfiles when missing
	oldExists, newExists bool
}

type loader struct {
	loaded
	repo   *gitutil.Repo
	head   string // commit with the changes, or "" for the work tree
	forced lockfile.Format
}

func (l *loader) note(format string, args ...any) {
	l.notes = append(l.notes, fmt.Sprintf(format, args...))
}

// changedLockfiles lists the lockfiles the change touches.
func (l *loader) changedLockfiles(ctx context.Context) ([]string, error) {
	changed, err := l.repo.Changed(ctx, l.baseCommit, l.head)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, p := range changed {
		if _, ok := lockfile.Detect(p); ok && !lockfile.Vendored(p) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	return paths, nil
}

// removedLockfiles reads the lockfiles the change deletes, except those in
// named.
func (l *loader) removedLockfiles(ctx context.Context, named []string) ([]*candidate, error) {
	paths, err := l.changedLockfiles(ctx)
	if err != nil {
		return nil, err
	}
	var out []*candidate
	for _, p := range paths {
		if slices.Contains(named, p) {
			continue
		}
		format, _ := lockfile.Detect(p)
		if _, exists, err := l.readNew(ctx, p); err != nil || exists {
			continue
		}
		data, exists, err := l.repo.ShowRegular(ctx, l.baseCommit, p)
		if err != nil || !exists {
			continue
		}
		if lf, err := lockfile.Parse(p, format, data); err == nil {
			out = append(out, &candidate{path: p, format: format, old: lf, oldExists: true})
		}
	}
	return out, nil
}

func (l *loader) readNew(ctx context.Context, p string) (data []byte, exists bool, err error) {
	if l.head != "" {
		return l.repo.ShowRegular(ctx, l.head, p)
	}
	data, err = readRegular(filepath.Join(l.repo.Root, filepath.FromSlash(p)), p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	return data, err == nil, err
}

// loadAll reads and parses both versions of each path. named says that the
// user gave the paths, so one that is missing or cannot be parsed is an
// error. Otherwise they were found by searching the repository, where a broken
// file (often a test fixture) should not stop the run: it goes to unread.
func (l *loader) loadAll(ctx context.Context, paths []string, named bool) ([]*candidate, error) {
	var out []*candidate
	for _, p := range paths {
		c := &candidate{path: p, format: l.forced}
		if c.format == "" {
			var ok bool
			if c.format, ok = lockfile.Detect(p); !ok {
				return nil, fmt.Errorf("%s: unknown lockfile type; use --type", p)
			}
		}
		oldData, oldExists, err := l.repo.ShowRegular(ctx, l.baseCommit, p)
		linked := errors.Is(err, gitutil.ErrNotRegular)
		if linked {
			// Replacing a link with a real lockfile is an improvement: judge
			// the new file on its own instead of refusing it.
			l.note("%v; everything in the new file is shown as added", err)
			oldData, oldExists, err = nil, false, nil
		}
		if err != nil {
			return nil, err
		}
		newData, newExists, err := l.readNew(ctx, p)
		if err != nil {
			return nil, err
		}
		if !oldExists && !newExists && !linked {
			where := "the work tree"
			if l.head != "" {
				where = "the --head revision"
			}
			return nil, fmt.Errorf("%s: no such file, neither in the base revision nor in %s", p, where)
		}
		c.oldExists, c.newExists = oldExists, newExists
		if c.new, err = lockfile.Parse(p, c.format, newData); err != nil {
			if named {
				return nil, err
			}
			l.note("skipped %v", err)
			l.unread = append(l.unread, p)
			continue
		}
		if c.old, err = lockfile.Parse(p, c.format, oldData); err != nil {
			// Refusing would also refuse the change that repairs the file.
			msg := "skipped the old version of %v"
			if newExists {
				msg += "; everything in the new file is shown as added"
			}
			l.note(msg, err)
			c.oldExists = false
			if c.old, err = lockfile.Parse(p, c.format, nil); err != nil {
				return nil, err
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// compare makes the inputs: each lockfile with its old version. pairs maps
// new lockfiles to the ones they replace; moves are looked for among the rest
// and in removed, which are not reported themselves.
func (l *loader) compare(cands []*candidate, pairs map[*candidate]*candidate, removed []*candidate) {
	why := map[*candidate]string{}
	used := map[*candidate]bool{}
	for to, from := range pairs {
		why[to], used[from] = "lockfile migration", true
	}
	var gone, added []*candidate
	for _, c := range cands {
		switch {
		case c.oldExists && !c.newExists && !used[c]:
			gone = append(gone, c)
		case !c.oldExists && c.newExists && pairs[c] == nil:
			added = append(added, c)
		}
	}
	for to, from := range pairMoves(append(gone, removed...), added) {
		if pairs == nil {
			pairs = map[*candidate]*candidate{}
		}
		pairs[to], why[to], used[from] = from, "moved or renamed lockfile", true
	}
	for _, c := range cands {
		if used[c] {
			continue
		}
		before := c.old
		if from := pairs[c]; from != nil {
			before = withoutLocal(from, c)
			c.new.Warnings = append([]string{fmt.Sprintf("compared with %s, which this change removes (%s)", from.path, why[c])}, c.new.Warnings...)
		}
		l.inputs = append(l.inputs, analyze.Input{Before: before, After: c.new})
	}
	sort.SliceStable(l.inputs, func(i, j int) bool { return l.inputs[i].After.Path < l.inputs[j].After.Path })
}

// pairMigrations finds lockfile migrations (yarn.lock to pnpm-lock.yaml,
// requirements.txt to uv.lock): one lockfile deleted and one of another
// format added in the same folder. Comparing the two is better than reporting
// everything removed and re-added. It maps the new lockfile to the old one.
func pairMigrations(cands []*candidate) map[*candidate]*candidate {
	type group struct{ deleted, added []*candidate }
	groups := map[string]*group{}
	for _, c := range cands {
		key := path.Dir(c.path) + "|" + string(c.format.Ecosystem())
		if groups[key] == nil {
			groups[key] = &group{}
		}
		switch {
		case c.oldExists && !c.newExists:
			groups[key].deleted = append(groups[key].deleted, c)
		case !c.oldExists && c.newExists:
			groups[key].added = append(groups[key].added, c)
		}
	}
	out := map[*candidate]*candidate{}
	for _, g := range groups {
		if len(g.deleted) == 1 && len(g.added) == 1 && g.deleted[0].format != g.added[0].format {
			out[g.added[0]] = g.deleted[0]
		}
	}
	return out
}

// minShared is the share of packages two lockfiles must have in common, at
// the same version, to count as one that moved. It is the share of lines git
// asks for to call a file renamed.
const minShared = 0.5

// pairMoves finds lockfiles that were moved or renamed and maps each to its
// old version. Only content decides, since a monorepo change can delete and
// add many lockfiles of the same name; the path only settles ties. A lockfile
// is paired at most once, so a second copy is reported as new.
//
// A pair cannot hide a new package: whatever the deleted lockfile did not
// hold at the same version is still reported.
func pairMoves(deleted, added []*candidate) map[*candidate]*candidate {
	type pair struct {
		from, to *candidate
		shared   float64
		near     int
	}
	keys := map[*candidate]map[string]bool{}
	for _, c := range deleted {
		keys[c] = packageSet(c.old)
	}
	for _, c := range added {
		keys[c] = packageSet(c.new)
	}
	var pairs []pair
	for _, from := range deleted {
		for _, to := range added {
			if from.format != to.format {
				continue
			}
			small, large := keys[from], keys[to]
			if len(small) > len(large) {
				small, large = large, small
			}
			if len(small) == 0 || float64(len(small)) < minShared*float64(len(large)) {
				continue
			}
			n := 0
			for k := range small {
				if large[k] {
					n++
				}
			}
			if s := float64(n) / float64(len(large)); s >= minShared {
				pairs = append(pairs, pair{from, to, s, nearness(from.path, to.path)})
			}
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		a, b := pairs[i], pairs[j]
		switch {
		case a.shared != b.shared:
			return a.shared > b.shared
		case a.near != b.near:
			return a.near > b.near
		case a.from.path != b.from.path:
			return a.from.path < b.from.path
		}
		return a.to.path < b.to.path
	})
	out, used := map[*candidate]*candidate{}, map[*candidate]bool{}
	for _, p := range pairs {
		if out[p.to] == nil && !used[p.from] {
			out[p.to], used[p.from] = p.from, true
		}
	}
	return out
}

func packageSet(lf *lockfile.Lockfile) map[string]bool {
	out := make(map[string]bool, len(lf.Packages))
	for _, p := range lf.Packages {
		out[p.Name+"\x00"+p.Version+"\x00"+p.Source] = true
	}
	return out
}

// nearness counts the folders two paths share at their start and end, and
// the file name.
func nearness(a, b string) int {
	x, y := strings.Split(a, "/"), strings.Split(b, "/")
	n := 0
	for len(x) > 0 && len(y) > 0 && x[len(x)-1] == y[len(y)-1] {
		x, y = x[:len(x)-1], y[:len(y)-1]
		n++
	}
	for len(x) > 0 && len(y) > 0 && x[0] == y[0] {
		x, y = x[1:], y[1:]
		n++
	}
	return n
}

// withoutLocal is the old lockfile of a pair. When it was in another folder,
// packages from local paths are left out: the same relative path now leads
// somewhere else, so they must be reported.
func withoutLocal(from, to *candidate) *lockfile.Lockfile {
	if path.Dir(from.path) == path.Dir(to.path) {
		return from.old
	}
	lf := *from.old
	lf.Packages = nil
	for _, p := range from.old.Packages {
		if !strings.HasPrefix(p.Source, "path:") && !strings.HasPrefix(p.Source, "file:") {
			lf.Packages = append(lf.Packages, p)
		}
	}
	return &lf
}
