package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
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
		old, oldOK, err := repo.Show(ctx, base, rel)
		if err != nil {
			continue
		}
		cur, err := os.ReadFile(filepath.Join(repo.Root, filepath.FromSlash(rel)))
		curOK := err == nil
		switch {
		case oldOK && !curOK:
			notes = append(notes, fmt.Sprintf("this change deletes %s, so its policy no longer applies; review that deletion", rel))
		case !oldOK && curOK:
			notes = append(notes, fmt.Sprintf("this change adds %s, and its policy was used to judge the change; review that file", rel))
		case oldOK && curOK && !bytes.Equal(old, cur):
			notes = append(notes, fmt.Sprintf("this change edits %s, and the edited policy was used to judge the change; review that edit", rel))
		}
	}
	return notes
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
