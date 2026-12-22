package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/config"
	"github.com/abdulbaset-ks/depdelta/internal/gitutil"
)

// rules is the policy a run applies, put together from the config files.
type rules struct {
	path     string // the config file, for messages; "" when there is none
	failOn   string
	scope    string // "" when not set
	licenses []analyze.LicensePolicy
	sources  analyze.SourcePolicy
	ignores  *config.Config // whose ignore entries apply, or nil
	// fromBase is true when the change under review could edit the config, so
	// it was only trusted where it makes the check stricter. pending then says
	// what else it asks for.
	fromBase bool
	pending  []string
}

// loadRules reads the config: the file named by --config, or else
// .depdelta.yml from the repository root (the current directory outside a
// repository).
//
// With --base, a change is under review, and it could excuse itself through a
// config it edits. So the config of the base revision applies, and the one in
// the work tree only adds to it what makes the check stricter. The base
// revision itself counts, not the merge base: whoever makes the change picks
// where it branches off, and could pick a commit with older, looser rules.
// A --config file outside the repository is not part of the change and is
// trusted as it is.
func loadRules(ctx context.Context, o options, env Env) (*rules, error) {
	repo, repoErr := gitutil.Open(ctx, env.Dir)
	root := env.Dir
	if repoErr == nil {
		root = repo.Root
	}
	own, err := loadConfig(o.config, root, env)
	if err != nil {
		return nil, err
	}
	if o.base == "" {
		if own == nil {
			return &rules{}, nil
		}
		r := &rules{path: own.Path, failOn: own.FailOnValue(), scope: own.VulnerabilityScope, sources: own.Sources, ignores: own}
		r.addLicenses(own)
		return r, nil
	}
	if repoErr != nil {
		return nil, repoErr
	}
	names := config.Names
	if o.config != "" {
		rel, ok := inRepo(repo.Root, env.Dir, o.config)
		if !ok {
			o.base = ""
			return loadRules(ctx, o, env)
		}
		names = []string{rel}
	}
	base, err := baseConfig(ctx, repo, o, env, names)
	if err != nil {
		return nil, err
	}
	return mergeRules(base, own, o), nil
}

func (r *rules) addLicenses(c *config.Config) {
	if !c.Licenses.Empty() {
		r.licenses = append(r.licenses, c.Licenses)
	}
}

// loadConfig reads the config from disk. It returns nil when there is none.
func loadConfig(file, root string, env Env) (*config.Config, error) {
	name, linked := file, false
	if file != "" {
		file = absPath(file, env.Dir)
		linked = isLinked(file, env.Dir)
	} else {
		var err error
		if file, err = config.Find(root); err != nil || file == "" {
			return nil, err
		}
		name = displayName(env.Dir, file)
		linked = isLinked(file, root)
	}
	if linked {
		if fi, err := os.Stat(file); err == nil && !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing to read %s: it is a link to something other than a file", name)
		}
	}
	c, err := config.Load(file, name)
	var bad *config.Error
	if linked && errors.As(err, &bad) {
		// The change may have planted the link, and its target, say a file
		// with credentials, would be quoted in a public log.
		return nil, fmt.Errorf("%s is not a valid config; it is a symbolic link, so the reason, which may quote the file, is not shown (check the file itself with --config)", name)
	}
	return c, err
}

// isLinked reports whether a path below dir leads through a symbolic link.
func isLinked(file, dir string) bool {
	if rel, ok := relInside(dir, file); ok {
		return realPath(file) != filepath.Join(realPath(dir), rel)
	}
	return realPath(file) != filepath.Join(realPath(filepath.Dir(file)), filepath.Base(file))
}

// relInside is path relative to dir, if it is written as inside dir.
func relInside(dir, path string) (string, bool) {
	rel, err := filepath.Rel(dir, path)
	return rel, err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// inRepo is the path in the repository of a file given on the command line.
// A file counts as inside when the path as written, or what it links to, is:
// either way a change can replace it.
func inRepo(root, dir, file string) (string, bool) {
	file = absPath(file, dir)
	root = realPath(root)
	paths := []string{file, filepath.Join(realPath(filepath.Dir(file)), filepath.Base(file)), realPath(file)}
	if rel, ok := relInside(dir, file); ok {
		paths = append([]string{filepath.Join(realPath(dir), rel)}, paths...)
	}
	for _, p := range paths {
		if rel, ok := relInside(root, p); ok {
			return filepath.ToSlash(rel), true
		}
	}
	return "", false
}

// displayName writes a path relative to the working directory.
func displayName(dir, path string) string {
	if rel, err := filepath.Rel(realPath(dir), filepath.Join(realPath(filepath.Dir(path)), filepath.Base(path))); err == nil {
		return filepath.ToSlash(rel)
	}
	return path
}

// baseConfig reads the config at the base revision, or nil when it has none.
// A config that cannot be read there is an error: what it asks for is not
// known, so a change could drop it unseen.
func baseConfig(ctx context.Context, repo *gitutil.Repo, o options, env Env, names []string) (*config.Config, error) {
	commit, err := repo.Resolve(ctx, o.base)
	if err != nil {
		return nil, err
	}
	var found *config.Config
	for _, rel := range names {
		data, ok, err := repo.ShowFollow(ctx, commit, rel)
		if errors.Is(err, gitutil.ErrNotRegular) {
			return nil, fmt.Errorf("cannot read the config of the base revision: %w; for a config outside the repository, give its own path with --config", err)
		}
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("both %s and %s exist at %s; keep one", names[0], names[1], o.base)
		}
		name := o.config
		if name == "" {
			name = displayName(env.Dir, filepath.Join(repo.Root, rel))
		}
		if found, err = config.Parse(name+" at "+o.base, data); err != nil {
			return nil, err
		}
		found.Path = name
	}
	return found, nil
}

// mergeRules applies the base config, plus what makes the check stricter in
// the change's own. Either may be nil.
func mergeRules(base, own *config.Config, o options) *rules {
	r := &rules{fromBase: true}
	switch {
	case base != nil:
		r.path, r.ignores, r.sources = base.Path, base, base.Sources
	case own != nil:
		r.path = own.Path
	}
	b, c := base, own
	if b == nil {
		b = &config.Config{}
	}
	if c == nil {
		c = &config.Config{}
	}
	merged := config.Config{FailOn: b.FailOn, FailOnFlags: slices.Clone(b.FailOnFlags)}
	if severityRank(c.FailOn) > severityRank(b.FailOn) {
		merged.FailOn = c.FailOn
	}
	for _, f := range c.FailOnFlags {
		if !slices.Contains(merged.FailOnFlags, f) {
			merged.FailOnFlags = append(merged.FailOnFlags, f)
		}
	}
	r.failOn = merged.FailOnValue()
	// Leaving dev dependencies out is the looser choice, so both must ask.
	r.scope = b.VulnerabilityScope
	if own != nil && c.VulnerabilityScope != analyze.ScopeRuntime {
		r.scope = c.VulnerabilityScope
	}
	// Denying more is always stricter, so both license policies apply.
	r.addLicenses(b)
	r.addLicenses(c)
	if own != nil {
		r.pending = pendingRules(b, c, merged, o)
	}
	return r
}

// severityRank orders the values of fail-on by how much they fail on.
func severityRank(s string) int {
	return slices.Index([]string{"critical", "high", "moderate", "low", "any"}, s)
}

// pendingRules says which settings of the change's config are looser than the
// base's, so they do not count yet.
func pendingRules(base, own *config.Config, merged config.Config, o options) []string {
	var out []string
	count := func(n int, one, many string) {
		switch {
		case n == 1:
			out = append(out, "1 "+one)
		case n > 1:
			out = append(out, fmt.Sprintf("%d %s", n, many))
		}
	}
	n := 0
	for _, e := range own.Ignore {
		if !slices.ContainsFunc(base.Ignore, func(x config.Ignore) bool { return x.Ignore == e.Ignore }) {
			n++
		}
	}
	count(n, "ignore entry", "ignore entries")
	n = 0
	for _, s := range own.Sources.Allow {
		if !slices.ContainsFunc(base.Sources.Allow, func(x analyze.SourcePattern) bool { return x.Text == s.Text }) {
			n++
		}
	}
	count(n, "allowed source", "allowed sources")
	if looserLicenses(base.Licenses, own.Licenses) {
		out = append(out, "the looser licenses")
	}
	if !o.failOnSet {
		if merged.FailOn != own.FailOn && severityRank(merged.FailOn) > severityRank(own.FailOn) {
			out = append(out, "the looser fail-on")
		}
		if slices.ContainsFunc(base.FailOnFlags, func(f string) bool { return !slices.Contains(own.FailOnFlags, f) }) {
			out = append(out, "the shorter fail-on-flags")
		}
	}
	if !o.scopeSet && own.VulnerabilityScope == analyze.ScopeRuntime && base.VulnerabilityScope != analyze.ScopeRuntime {
		out = append(out, "vulnerability-scope: runtime")
	}
	return out
}

// looserLicenses reports whether own accepts something base does not.
func looserLicenses(base, own analyze.LicensePolicy) bool {
	missing := func(want, have []string) bool {
		return slices.ContainsFunc(want, func(w string) bool {
			return !slices.ContainsFunc(have, func(h string) bool { return strings.EqualFold(w, h) })
		})
	}
	if len(base.Allow) > 0 && (len(own.Allow) == 0 || missing(own.Allow, base.Allow)) {
		return true
	}
	return missing(base.Deny, own.Deny)
}

// configChanges compares the config files at the base commit with the ones
// in the work tree and describes each difference, and whether it counted, so
// that a reviewer looks at it too.
func configChanges(ctx context.Context, o options, env Env, base string, r *rules) []string {
	repo, err := gitutil.Open(ctx, env.Dir)
	if err != nil {
		return nil
	}
	rels := config.Names
	if o.config != "" {
		rel, ok := inRepo(repo.Root, env.Dir, o.config)
		if !ok {
			return nil // outside the repository: the change cannot edit it
		}
		rels = []string{rel}
	}
	var notes []string
	for _, rel := range rels {
		diff := configDiff(ctx, repo, base, rel, 0)
		if diff == "" {
			continue
		}
		verb := map[string]string{"deleted": "deletes", "added": "adds", "edited": "edits"}[diff]
		note := fmt.Sprintf("this change %s %s", verb, rel)
		switch {
		case r.fromBase && diff == "deleted":
			note += ". The rules of the base revision still apply; the deletion takes effect after it is merged"
		case r.fromBase:
			note += ". New rules that loosen the check take effect only after they are merged; stricter ones count now"
			if len(r.pending) > 0 {
				note += ". Not in effect yet: " + strings.Join(r.pending, ", ")
			}
		case diff == "deleted":
			note += ", so its policy no longer applies; review that deletion"
		case diff == "added":
			note += ", and its policy was used to judge the change; review that file"
		default:
			note += ", and the edited policy was used to judge the change; review that edit"
		}
		notes = append(notes, note)
	}
	return notes
}

// configDiff compares a file at the base commit with the work tree and
// returns "added", "deleted", "edited" or "". A symbolic link is compared as
// a link (git stores its target path), and then its target is compared too,
// when the target is inside the repository.
func configDiff(ctx context.Context, repo *gitutil.Repo, base, rel string, depth int) string {
	old, oldOK, err := repo.Show(ctx, base, rel)
	if err != nil || depth > 4 {
		return ""
	}
	abs := filepath.Join(repo.Root, filepath.FromSlash(rel))
	fi, err := os.Lstat(abs)
	curOK := err == nil
	var cur []byte
	isLink := curOK && fi.Mode()&os.ModeSymlink != 0
	if isLink {
		target, err := os.Readlink(abs)
		if err != nil {
			return ""
		}
		cur = []byte(filepath.ToSlash(target))
	} else if curOK {
		if cur, err = os.ReadFile(abs); err != nil {
			curOK = false
		}
	}
	switch {
	case oldOK && !curOK:
		return "deleted"
	case !oldOK && curOK:
		return "added"
	case !oldOK || !bytes.Equal(old, cur):
		if oldOK {
			return "edited"
		}
		return ""
	}
	if !isLink {
		return ""
	}
	// The link is unchanged; its target may not be.
	target := string(cur)
	if path.IsAbs(target) {
		return ""
	}
	next := path.Clean(path.Join(path.Dir(rel), target))
	if next == ".." || strings.HasPrefix(next, "../") {
		return ""
	}
	if configDiff(ctx, repo, base, next, depth+1) != "" {
		return "edited"
	}
	return ""
}

// realPath resolves symbolic links and, on Windows, short 8.3 names, so two
// spellings of one directory compare equal. It returns path unchanged when
// that fails.
func realPath(path string) string {
	if r, err := filepath.EvalSymlinks(path); err == nil {
		return r
	}
	return path
}
