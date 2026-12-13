package cli

import (
	"context"
	"path/filepath"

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
	if rel, err := filepath.Rel(env.Dir, path); err == nil {
		name = filepath.ToSlash(rel)
	}
	return config.Load(path, name)
}
