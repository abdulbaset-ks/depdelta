package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/config"
	"github.com/abdulbaset-ks/depdelta/internal/gitutil"
)

// loadConfig reads the file named by --config, or else .depdelta.yml from
// the repository root (the current directory outside a repository). It
// returns nil when there is no config file.
func loadConfig(ctx context.Context, o options, env Env) (*config.Config, error) {
	if o.config != "" {
		path := o.config
		if !filepath.IsAbs(path) {
			path = filepath.Join(env.Dir, path)
		}
		return config.Load(path, o.config)
	}
	root := env.Dir
	if repo, err := gitutil.Open(ctx, env.Dir); err == nil {
		root = repo.Root
	}
	path, err := config.Find(root)
	if err != nil || path == "" {
		return nil, err
	}
	name := path
	if rel, err := filepath.Rel(realPath(env.Dir), realPath(path)); err == nil {
		name = filepath.ToSlash(rel)
	}
	return config.Load(path, name)
}

// configChanges compares the config files at the base commit with the ones
// in the work tree and describes each difference. A change that adds, edits
// or removes the config changes the policy that judges it, so the report
// must say so.
func configChanges(ctx context.Context, o options, env Env, base string) []string {
	repo, err := gitutil.Open(ctx, env.Dir)
	if err != nil {
		return nil
	}
	var rels []string
	if o.config != "" {
		path := o.config
		if !filepath.IsAbs(path) {
			path = filepath.Join(env.Dir, path)
		}
		rel, err := repo.Rel(path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			return nil // outside the repository: the change cannot edit it
		}
		rels = []string{rel}
	} else {
		rels = config.Names
	}
	var notes []string
	for _, rel := range rels {
		switch configDiff(ctx, repo, base, rel, 0) {
		case "deleted":
			notes = append(notes, fmt.Sprintf("this change deletes %s, so its policy no longer applies; review that deletion", rel))
		case "added":
			notes = append(notes, fmt.Sprintf("this change adds %s, and its policy was used to judge the change; review that file", rel))
		case "edited":
			notes = append(notes, fmt.Sprintf("this change edits %s, and the edited policy was used to judge the change; review that edit", rel))
		}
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
