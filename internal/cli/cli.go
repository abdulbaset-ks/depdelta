// Package cli implements the depdelta command.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/depsdev"
	"github.com/abdulbaset-ks/depdelta/internal/gitutil"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
	"github.com/abdulbaset-ks/depdelta/internal/registry"
	"github.com/abdulbaset-ks/depdelta/internal/report"
	"github.com/abdulbaset-ks/depdelta/internal/version"
)

// Exit codes.
const (
	ExitOK     = 0
	ExitFailed = 1 // the --fail-on policy was violated
	ExitError  = 2 // bad usage or a runtime error
)

const usage = `depdelta shows what a dependency change brings in: new known
vulnerabilities, license changes, install scripts and brand-new releases.

Usage:
  depdelta [flags]                    compare uncommitted lockfile changes with HEAD
  depdelta [flags] --base REF [PATH]  compare lockfiles changed since REF (all, or PATH)
  depdelta [flags] OLD NEW            compare two lockfiles; either may be REV:PATH

Examples:
  depdelta --base origin/main
  depdelta --base main --fail-on high,install-script
  depdelta old/package-lock.json package-lock.json --format markdown
  depdelta HEAD~1:poetry.lock poetry.lock

Supported: package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml,
bun.lock, requirements*.txt, Pipfile.lock, poetry.lock, uv.lock, go.mod,
Cargo.lock, Gemfile.lock, gems.locked, composer.lock, packages.lock.json,
gradle.lockfile, buildscript-gradle.lockfile

Flags:
`

type options struct {
	base, head  string
	format      string
	output      string
	sarif       string
	failOn      string
	failOnSet   bool // --fail-on was given, so it overrides the config file
	scope       string
	scopeSet    bool // --vulnerability-scope was given, so it overrides the config file
	config      string
	minAge      string
	lockType    string
	color       string
	offline     bool
	noMetadata  bool
	noInspect   bool
	npmURL      string
	pypiURL     string
	cratesURL   string
	verbose     bool
	showVersion bool
	osvURL      string
	depsdevURL  string
}

// Env is what Run needs from the outside world.
type Env struct {
	Stdout, Stderr io.Writer
	// Dir is the working directory.
	Dir string
	// Getenv reads environment variables.
	Getenv func(string) string
	// IsTerminal reports whether Stdout is a terminal.
	IsTerminal bool
	Now        func() time.Time
}

// Run runs depdelta and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Getenv == nil {
		env.Getenv = func(string) string { return "" }
	}
	if env.Now == nil {
		env.Now = time.Now
	}
	var o options
	fset := flag.NewFlagSet("depdelta", flag.ContinueOnError)
	fset.SetOutput(env.Stderr)
	fset.StringVar(&o.base, "base", "", "git revision to compare against (default HEAD when no files are given)")
	fset.StringVar(&o.head, "head", "", "git revision with the changes (default: the working tree)")
	fset.StringVar(&o.format, "format", "text", "output format: text, markdown, json or sarif")
	fset.StringVar(&o.format, "f", "text", "shorthand for --format")
	fset.StringVar(&o.output, "output", "", "write the report to this file instead of standard output")
	fset.StringVar(&o.output, "o", "", "shorthand for --output")
	fset.StringVar(&o.sarif, "sarif", "", "also write a SARIF report to this file, for GitHub Code Scanning")
	fset.StringVar(&o.failOn, "fail-on", "none", "exit with status 1 on: a vulnerability severity (any, low, moderate,\nhigh, critical) and/or flags (malicious-code, suspicious-code,\nnot-inspected, typosquat, provenance-lost, non-registry,\ninstall-script, recent, new-publisher, license-denied, license-changed,\ndeprecated, major), comma-separated; overrides the config file")
	fset.StringVar(&o.scope, "vulnerability-scope", "all", "which changes the severity in --fail-on counts: all, or runtime to leave out\nvulnerabilities in dev-only dependencies (flags still count for them);\noverrides the config file")
	fset.StringVar(&o.config, "config", "", "read the config from this file (default: .depdelta.yml in the repository root)")
	fset.StringVar(&o.minAge, "min-age", "7d", "flag versions published more recently than this (e.g. 72h, 14d; 0 disables)")
	fset.StringVar(&o.lockType, "type", "", "lockfile type when it cannot be told from the file name\n(e.g. requirements.txt for a file named deps.lock)")
	fset.StringVar(&o.color, "color", "auto", "color text output: auto, always or never")
	fset.BoolVar(&o.offline, "offline", false, "skip all network checks; only list the changes")
	fset.BoolVar(&o.noMetadata, "no-metadata", false, "skip license, publish date and deprecation checks (deps.dev)")
	fset.BoolVar(&o.noInspect, "no-inspect", false, "skip downloading and inspecting the code of new package versions")
	fset.BoolVar(&o.verbose, "verbose", false, "also list vulnerabilities that were already present")
	fset.BoolVar(&o.showVersion, "version", false, "print the version and exit")
	fset.StringVar(&o.osvURL, "osv-url", osv.DefaultURL, "OSV API base URL")
	fset.StringVar(&o.depsdevURL, "depsdev-url", depsdev.DefaultURL, "deps.dev API base URL")
	fset.StringVar(&o.npmURL, "npm-registry", registry.DefaultNpmURL, "npm registry base URL, for code inspection")
	fset.StringVar(&o.pypiURL, "pypi-registry", registry.DefaultPyPIURL, "PyPI base URL, for code inspection")
	fset.StringVar(&o.cratesURL, "crates-registry", registry.DefaultCratesURL, "crates.io download base URL, for code inspection")
	fset.Usage = func() {
		fmt.Fprint(env.Stderr, usage)
		fset.PrintDefaults()
	}

	positional, err := parseInterspersed(fset, args)
	if errors.Is(err, flag.ErrHelp) {
		return ExitOK
	}
	if err != nil {
		return ExitError
	}
	fset.Visit(func(f *flag.Flag) {
		o.failOnSet = o.failOnSet || f.Name == "fail-on"
		o.scopeSet = o.scopeSet || f.Name == "vulnerability-scope"
	})
	if o.showVersion {
		fmt.Fprintln(env.Stdout, "depdelta", version.Version)
		return ExitOK
	}
	code, err := run(ctx, o, positional, env)
	if err != nil {
		fmt.Fprintln(env.Stderr, "depdelta:", report.Printable(err.Error()))
		return ExitError
	}
	return code
}

// parseInterspersed allows flags after positional arguments.
func parseInterspersed(fset *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fset.Parse(args); err != nil {
			return nil, err
		}
		rest := fset.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		if rest[0] == "--" || (len(args) > 0 && len(rest) < len(args) && args[len(args)-len(rest)-1] == "--") {
			if rest[0] == "--" {
				rest = rest[1:]
			}
			return append(positional, rest...), nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

func run(ctx context.Context, o options, args []string, env Env) (int, error) {
	switch o.format {
	case "text", "markdown", "md", "json", "sarif":
	default:
		return 0, fmt.Errorf("unknown --format %q (use text, markdown, json or sarif)", o.format)
	}
	switch o.color {
	case "auto", "always", "never":
	default:
		return 0, fmt.Errorf("unknown --color %q (use auto, always or never)", o.color)
	}
	cfg, err := loadConfig(ctx, o, env)
	if err != nil {
		return 0, err
	}
	// source names where the policy came from, for error messages.
	source := "--fail-on"
	if cfg != nil && !o.failOnSet {
		o.failOn = cfg.FailOnValue()
		source = "fail-on in " + cfg.Path + " (override with --fail-on)"
	}
	policy, err := analyze.ParsePolicy(o.failOn)
	if err != nil {
		return 0, err
	}
	scopeFromFile := ""
	if cfg != nil && !o.scopeSet && cfg.VulnerabilityScope != "" {
		o.scope = cfg.VulnerabilityScope
		scopeFromFile = cfg.Path
	}
	if policy.RuntimeOnly, err = analyze.ParseScope(o.scope); err != nil {
		return 0, fmt.Errorf("--vulnerability-scope: %w", err)
	}
	if slices.Contains(policy.Flags, analyze.FlagLicenseDenied) && (cfg == nil || cfg.Licenses.Empty()) {
		return 0, fmt.Errorf("%s: license-denied needs a licenses section in .depdelta.yml to deny anything", source)
	}
	if o.sarif == "-" {
		return 0, errors.New("--sarif needs a file name; use --format sarif to write SARIF to standard output")
	}
	if o.sarif != "" && o.output != "" && o.output != "-" && absPath(o.sarif, env.Dir) == absPath(o.output, env.Dir) {
		return 0, errors.New("--sarif and --output name the same file; use --format sarif or a different file")
	}
	minAge, err := parseAge(o.minAge)
	if err != nil {
		return 0, err
	}
	var forced lockfile.Format
	if o.lockType != "" {
		if forced, err = lockfile.ParseFormat(o.lockType); err != nil {
			return 0, err
		}
	}
	if o.offline && policy.VulnGate {
		return 0, fmt.Errorf("%s: a severity needs vulnerability checks; remove --offline", source)
	}
	if o.offline || o.noInspect {
		for _, f := range policy.Flags {
			if f == analyze.FlagMalicious || f == analyze.FlagSuspicious || f == analyze.FlagNotInspected || f == analyze.FlagProvenanceLost || f == analyze.FlagNewPublisher {
				return 0, fmt.Errorf("%s: %s needs code inspection; remove --offline and --no-inspect", source, f)
			}
		}
	}

	var skippedFiles []string
	var baseCommit string
	inputs, err := loadInputs(ctx, o, args, forced, env, &skippedFiles, &baseCommit)
	if err != nil {
		return 0, err
	}
	// A change that edits the config also edits the policy that judges it.
	// Say so, so a reviewer looks at that edit too.
	var configNotes []string
	if baseCommit != "" {
		configNotes = configChanges(ctx, o, env, baseCommit)
	}

	opts := analyze.Options{MinAge: minAge, Now: env.Now}
	if !o.offline {
		opts.OSV = osv.NewClient(o.osvURL)
		if !o.noMetadata {
			opts.DepsDev = depsdev.NewClient(o.depsdevURL)
		}
		if !o.noInspect {
			reg := registry.NewClient()
			reg.NpmURL = strings.TrimRight(o.npmURL, "/")
			reg.PyPIURL = strings.TrimRight(o.pypiURL, "/")
			reg.CratesURL = strings.TrimRight(o.cratesURL, "/")
			opts.Registry = reg
		}
	}
	res, err := analyze.Run(ctx, inputs, opts)
	if err != nil {
		return 0, err
	}
	res.Notes = append(skippedFiles, res.Notes...)
	res.ConfigChanges = configNotes
	if cfg != nil {
		res.ApplyLicensePolicy(cfg.Licenses)
		res.ApplySourcePolicy(cfg.Sources)
		ignores, expired := cfg.ActiveIgnores(env.Now())
		res.Notes = append(res.Notes, expired...)
		res.ApplyIgnores(ignores)
	}
	violations := res.Violations(policy)

	data := report.Data{Result: res, Violations: violations, Policy: o.failOn, MinAge: minAge, Now: env.Now(),
		RuntimeOnly: policy.RuntimeOnly && policy.VulnGate, ScopeFile: scopeFromFile}
	if cfg != nil && !o.failOnSet {
		data.PolicyFile = cfg.Path
	}
	var out io.Writer = env.Stdout
	var file *os.File
	if o.output != "" && o.output != "-" {
		path := o.output
		if !filepath.IsAbs(path) {
			path = filepath.Join(env.Dir, path)
		}
		if file, err = createReport(path); err != nil {
			return 0, err
		}
		defer file.Close()
		out = file
	}
	switch o.format {
	case "json":
		err = report.JSON(out, data)
	case "markdown", "md":
		err = report.Markdown(out, data)
	case "sarif":
		err = report.SARIF(out, data)
	default:
		color := o.color == "always" || (o.color == "auto" && file == nil && env.IsTerminal &&
			env.Getenv("NO_COLOR") == "" && env.Getenv("TERM") != "dumb")
		err = report.Text(out, data, report.TextOptions{Color: color, Verbose: o.verbose})
	}
	if err != nil {
		return 0, err
	}
	if file != nil {
		if err := file.Close(); err != nil {
			return 0, err
		}
	}
	if o.sarif != "" {
		if err := writeSARIF(o.sarif, env.Dir, data); err != nil {
			return 0, err
		}
	}
	if len(violations) > 0 {
		if file != nil || o.format != "text" {
			// The report went elsewhere or is not for people; say why we fail.
			fmt.Fprintf(env.Stderr, "depdelta: %s: %d problem(s)\n", report.Printable(report.PolicyLabel(data)), len(violations))
			for _, v := range violations {
				fmt.Fprintln(env.Stderr, "  -", report.Printable(v))
			}
		}
		return ExitFailed, nil
	}
	return ExitOK, nil
}

// writeSARIF writes the extra SARIF report asked for with --sarif, so one
// run can make both a readable report and a Code Scanning upload.
func writeSARIF(path, dir string, data report.Data) error {
	f, err := createReport(absPath(path, dir))
	if err != nil {
		return err
	}
	if err := report.SARIF(f, data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// createReport creates or truncates a report file. It refuses a path that
// is a symbolic link or not a regular file: in CI the work tree is the
// pull request's, and a link it plants there must not redirect the write.
func createReport(path string) (*os.File, error) {
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to write %s: it is a symbolic link or not a regular file", path)
	}
	return os.Create(path)
}

// absPath resolves a file name given on the command line against dir.
func absPath(path, dir string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	return filepath.Clean(path)
}

// parseAge reads durations like "7d", "36h" or "0".
func parseAge(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseFloat(days, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid --min-age %q", s)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid --min-age %q (examples: 7d, 72h, 0)", s)
	}
	return d, nil
}

func loadInputs(ctx context.Context, o options, args []string, forced lockfile.Format, env Env, skipped *[]string, baseOut *string) ([]analyze.Input, error) {
	if len(args) == 2 && o.base == "" && o.head == "" {
		return loadPair(ctx, args[0], args[1], forced, env)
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
	*baseOut = baseCommit

	var paths []string
	if len(args) > 0 {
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
	} else {
		changed, err := repo.Changed(ctx, baseCommit, headCommit)
		if err != nil {
			return nil, err
		}
		for _, p := range changed {
			if _, ok := lockfile.Detect(p); ok && !ignoredPath(p) {
				paths = append(paths, p)
			}
		}
		sort.Strings(paths)
	}

	type candidate struct {
		path                string
		format              lockfile.Format
		oldData, newData    []byte
		oldExists, newExist bool
	}
	var cands []*candidate
	for _, p := range paths {
		format := forced
		if format == "" {
			var ok bool
			if format, ok = lockfile.Detect(p); !ok {
				return nil, fmt.Errorf("%s: unknown lockfile type; use --type", p)
			}
		}
		c := &candidate{path: p, format: format}
		c.oldData, c.oldExists, err = repo.ShowRegular(ctx, baseCommit, p)
		if errors.Is(err, gitutil.ErrNotRegular) {
			// Replacing a link with a real lockfile is an improvement: judge
			// the new file on its own instead of refusing it.
			*skipped = append(*skipped, fmt.Sprintf("%v; everything in the new file is shown as added", err))
			c.oldExists, err = false, nil
		}
		if err != nil {
			return nil, err
		}
		if headCommit != "" {
			if c.newData, c.newExist, err = repo.ShowRegular(ctx, headCommit, p); err != nil {
				return nil, err
			}
		} else {
			c.newData, err = readRegular(filepath.Join(repo.Root, filepath.FromSlash(p)), p)
			switch {
			case err == nil:
				c.newExist = true
			case !errors.Is(err, fs.ErrNotExist):
				return nil, err
			}
		}
		cands = append(cands, c)
	}

	// A lockfile migration (yarn.lock to pnpm-lock.yaml, requirements.txt to
	// uv.lock) deletes one lockfile and adds another in the same folder.
	// Compare the two, instead of reporting everything removed and re-added.
	if len(args) == 0 {
		type group struct{ deleted, added []*candidate }
		groups := map[string]*group{}
		for _, c := range cands {
			key := path.Dir(c.path) + "|" + string(c.format.Ecosystem())
			if groups[key] == nil {
				groups[key] = &group{}
			}
			switch {
			case c.oldExists && !c.newExist:
				groups[key].deleted = append(groups[key].deleted, c)
			case !c.oldExists && c.newExist:
				groups[key].added = append(groups[key].added, c)
			}
		}
		paired := map[*candidate]bool{}
		var migrations []analyze.Input
		for _, g := range groups {
			if len(g.deleted) != 1 || len(g.added) != 1 || g.deleted[0].format == g.added[0].format {
				continue
			}
			from, to := g.deleted[0], g.added[0]
			before, err := lockfile.Parse(from.path, from.format, from.oldData)
			if err != nil {
				*skipped = append(*skipped, fmt.Sprintf("skipped the old version of %v", err))
				continue
			}
			after, err := lockfile.Parse(to.path, to.format, to.newData)
			if err != nil {
				*skipped = append(*skipped, fmt.Sprintf("skipped %v", err))
				continue
			}
			after.Warnings = append([]string{fmt.Sprintf("compared with %s, which this change removes (lockfile migration)", from.path)}, after.Warnings...)
			migrations = append(migrations, analyze.Input{Before: before, After: after})
			paired[from], paired[to] = true, true
		}
		var rest []*candidate
		for _, c := range cands {
			if !paired[c] {
				rest = append(rest, c)
			}
		}
		cands = rest
		var inputs []analyze.Input
		for _, c := range cands {
			in, err := parsePair(c.path, c.format, c.oldData, c.newData)
			if err != nil {
				// Found by searching the repository, not named by the user:
				// a broken file (often a test fixture) should not stop the run.
				*skipped = append(*skipped, "skipped "+err.Error())
				continue
			}
			inputs = append(inputs, in)
		}
		inputs = append(inputs, migrations...)
		sort.SliceStable(inputs, func(i, j int) bool { return inputs[i].After.Path < inputs[j].After.Path })
		return inputs, nil
	}

	var inputs []analyze.Input
	for _, c := range cands {
		in, err := parsePair(c.path, c.format, c.oldData, c.newData)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, in)
	}
	return inputs, nil
}

// ignoredPath skips lockfiles inside dependency folders and test fixtures
// of vendored code, which are not the project's own dependencies.
func ignoredPath(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if part == "node_modules" || part == "vendor" || part == ".venv" {
			return true
		}
	}
	return false
}

func loadPair(ctx context.Context, oldArg, newArg string, forced lockfile.Format, env Env) ([]analyze.Input, error) {
	var repo *gitutil.Repo
	read := func(arg string) ([]byte, string, error) {
		p := arg
		if !filepath.IsAbs(p) {
			p = filepath.Join(env.Dir, p)
		}
		if err := insideDir(env.Dir, p); err != nil {
			return nil, "", err
		}
		data, err := readRegular(p, arg)
		if err == nil {
			return data, arg, nil
		}
		rev, path, isRev := strings.Cut(arg, ":")
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, "", err
		}
		// A one-letter "revision" is a Windows drive letter.
		if !isRev || rev == "" || len(rev) == 1 {
			return nil, "", fmt.Errorf("%s: no such file", arg)
		}
		// REV:PATH, with PATH relative to the current directory.
		if repo == nil {
			if repo, err = gitutil.Open(ctx, env.Dir); err != nil {
				return nil, "", fmt.Errorf("%s: no such file, and %v", arg, err)
			}
		}
		commit, err := repo.Resolve(ctx, rev)
		if err != nil {
			return nil, "", err
		}
		rel, err := repo.Rel(filepath.Join(env.Dir, path))
		if err != nil {
			return nil, "", err
		}
		data, ok, err := repo.ShowRegular(ctx, commit, rel)
		if err != nil {
			return nil, "", err
		}
		if !ok {
			return nil, "", fmt.Errorf("%s does not exist in %s", rel, rev)
		}
		return data, path, nil
	}
	oldData, _, err := read(oldArg)
	if err != nil {
		return nil, err
	}
	newData, name, err := read(newArg)
	if err != nil {
		return nil, err
	}
	format := forced
	if format == "" {
		var ok bool
		if format, ok = lockfile.Detect(name); !ok {
			if format, ok = lockfile.Detect(oldArg); !ok {
				return nil, fmt.Errorf("cannot tell the lockfile type of %s; use --type", newArg)
			}
		}
	}
	in, err := parsePair(name, format, oldData, newData)
	if err != nil {
		return nil, err
	}
	return []analyze.Input{in}, nil
}

// readRegular reads a lockfile from disk. It refuses a symbolic link and
// anything else that is not a regular file: in CI the work tree is the pull
// request's, and a link it plants there must not make depdelta read (and
// report on) a file outside it. name is how the file is called in errors.
func readRegular(path, name string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	refused := fmt.Errorf("refusing to read %s: it is a symbolic link or not a regular file", name)
	if !before.Mode().IsRegular() {
		return nil, refused
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The file may have been swapped for a link since the check.
	if after, err := f.Stat(); err != nil || !os.SameFile(before, after) {
		return nil, refused
	}
	return io.ReadAll(f)
}

// insideDir refuses a path that is written as inside dir but leaves it
// through a symbolic link to a folder.
func insideDir(dir, path string) error {
	within := func(base, p string) bool {
		rel, err := filepath.Rel(base, p)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	parent := filepath.Dir(path)
	if within(dir, parent) && !within(realPath(dir), realPath(parent)) {
		if _, err := os.Stat(parent); err == nil {
			return fmt.Errorf("refusing to read %s: its folder is a symbolic link that leaves %s", path, dir)
		}
	}
	return nil
}

func parsePair(path string, format lockfile.Format, oldData, newData []byte) (analyze.Input, error) {
	before, err := lockfile.Parse(path, format, oldData)
	if err != nil {
		return analyze.Input{}, fmt.Errorf("old version of %w", err)
	}
	after, err := lockfile.Parse(path, format, newData)
	if err != nil {
		return analyze.Input{}, err
	}
	return analyze.Input{Before: before, After: after}, nil
}
