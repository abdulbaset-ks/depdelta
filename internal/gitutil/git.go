// Package gitutil reads files and changes from a git repository by running
// the git command.
package gitutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
)

// Repo is a git work tree.
type Repo struct {
	// Root is the absolute path of the work tree.
	Root string
}

// Open finds the repository containing dir.
func Open(ctx context.Context, dir string) (*Repo, error) {
	out, err := run(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("not inside a git repository: %w", err)
	}
	root := strings.TrimSpace(string(out))
	return &Repo{Root: filepath.FromSlash(root)}, nil
}

func run(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = err.Error()
			}
			return nil, errors.New(msg)
		}
		return nil, err
	}
	return out, nil
}

func (r *Repo) git(ctx context.Context, args ...string) ([]byte, error) {
	return run(ctx, r.Root, args...)
}

// Resolve returns the commit a revision names.
func (r *Repo) Resolve(ctx context.Context, rev string) (string, error) {
	if strings.HasPrefix(rev, "-") {
		return "", fmt.Errorf("invalid revision %q", rev)
	}
	out, err := r.git(ctx, "rev-parse", "--verify", "--quiet", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("unknown revision %q (in a shallow clone, fetch it first)", rev)
	}
	return strings.TrimSpace(string(out)), nil
}

// MergeBase returns the best common ancestor of two commits, or an error
// when there is none (or history is too shallow to tell).
func (r *Repo) MergeBase(ctx context.Context, a, b string) (string, error) {
	out, err := r.git(ctx, "merge-base", a, b)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ErrNotRegular is returned for a path that is a symbolic link, a submodule
// or a folder in a commit.
var ErrNotRegular = errors.New("is a symbolic link or not a regular file")

// ShowRegular is Show for files that must be regular. git stores a symbolic
// link as a file holding the target's path, which is not what a tool that
// opens the link would read.
func (r *Repo) ShowRegular(ctx context.Context, commit, path string) (data []byte, exists bool, err error) {
	out, err := r.git(ctx, "ls-tree", "-z", commit, "--", path)
	if err != nil {
		return nil, false, err
	}
	if len(out) > 0 && !bytes.HasPrefix(out, []byte("100")) { // file modes are 100644 and 100755
		return nil, true, fmt.Errorf("refusing to read %s at %.12s: it %w", path, commit, ErrNotRegular)
	}
	return r.Show(ctx, commit, path)
}

// Show returns a file's content at a commit. path is relative to the
// repository root with forward slashes. exists is false when the file is
// not in that commit.
func (r *Repo) Show(ctx context.Context, commit, path string) (data []byte, exists bool, err error) {
	out, err := r.git(ctx, "ls-tree", "-z", "--name-only", commit, "--", path)
	if err != nil {
		return nil, false, err
	}
	if len(bytes.TrimRight(out, "\x00")) == 0 {
		return nil, false, nil
	}
	data, err = r.git(ctx, "cat-file", "blob", commit+":"+path)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// ShowFollow is Show for a path that may be a symbolic link to a file in the
// same commit. It fails with ErrNotRegular for a link that cannot be followed
// inside the commit.
func (r *Repo) ShowFollow(ctx context.Context, commit, file string) (data []byte, exists bool, err error) {
	name := file
	bad := fmt.Errorf("%s at %.12s %w", name, commit, ErrNotRegular)
	for range 5 {
		// A folder on the way that is a link would make the file look missing.
		for i, c := range file {
			if c == '/' {
				if mode, err := r.mode(ctx, commit, file[:i]); err != nil || mode == modeLink {
					return nil, true, errors.Join(err, bad)
				}
			}
		}
		mode, err := r.mode(ctx, commit, file)
		switch {
		case err != nil:
			return nil, false, err
		case mode == "" && file == name:
			return nil, false, nil
		case strings.HasPrefix(mode, "100"):
			return r.Show(ctx, commit, file)
		case mode != modeLink:
			return nil, true, bad
		}
		target, _, err := r.Show(ctx, commit, file)
		if err != nil {
			return nil, true, err
		}
		to := filepath.ToSlash(string(target))
		if file = path.Join(path.Dir(file), to); path.IsAbs(to) || file == ".." || strings.HasPrefix(file, "../") {
			return nil, true, bad
		}
	}
	return nil, true, bad
}

const modeLink = "120000"

// mode is the git file mode of a path in a commit, or "" when it is missing.
func (r *Repo) mode(ctx context.Context, commit, file string) (string, error) {
	out, err := r.git(ctx, "ls-tree", "-z", commit, "--", file)
	mode, _, _ := strings.Cut(string(out), " ")
	return mode, err
}

// Changed lists files (relative to the root, forward slashes) that differ
// between base and head. When head is empty it compares base with the work
// tree and includes untracked files that are not ignored.
func (r *Repo) Changed(ctx context.Context, base, head string) ([]string, error) {
	args := []string{"-c", "core.quotepath=off", "diff", "--name-only", "--no-renames", "-z", base}
	if head != "" {
		args = append(args, head)
	}
	args = append(args, "--")
	out, err := r.git(ctx, args...)
	if err != nil {
		return nil, err
	}
	files := splitZ(out)
	if head == "" {
		untracked, err := r.git(ctx, "ls-files", "-z", "--others", "--exclude-standard")
		if err != nil {
			return nil, err
		}
		files = append(files, splitZ(untracked)...)
	}
	return files, nil
}

// Rel converts a path on disk to a repository-relative slash path.
func (r *Repo) Rel(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	// Resolve symlinks on both sides (macOS /tmp is /private/tmp).
	if e, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		abs = filepath.Join(e, filepath.Base(abs))
	}
	root := r.Root
	if e, err := filepath.EvalSymlinks(root); err == nil {
		root = e
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%s is outside the repository %s", path, r.Root)
	}
	return filepath.ToSlash(rel), nil
}

func splitZ(b []byte) []string {
	var out []string
	for _, s := range strings.Split(string(b), "\x00") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
