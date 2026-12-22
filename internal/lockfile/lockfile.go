// Package lockfile detects and parses dependency lockfiles into a flat list
// of resolved packages.
package lockfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
	"golang.org/x/mod/modfile"
	"gopkg.in/yaml.v3"
)

// Ecosystem names follow the OSV schema (https://ossf.github.io/osv-schema/).
type Ecosystem string

const (
	Npm      Ecosystem = "npm"
	PyPI     Ecosystem = "PyPI"
	Go       Ecosystem = "Go"
	CratesIO Ecosystem = "crates.io"
)

// Ecosystems with lockfile support but no code inspection.
const (
	RubyGems  Ecosystem = "RubyGems"
	Packagist Ecosystem = "Packagist"
	NuGet     Ecosystem = "NuGet"
	Maven     Ecosystem = "Maven"
)

// Ecosystems lists every ecosystem a supported lockfile can belong to.
var Ecosystems = []Ecosystem{Npm, PyPI, Go, CratesIO, RubyGems, Packagist, NuGet, Maven}

// Package is one resolved package version found in a lockfile.
type Package struct {
	Name      string
	Version   string
	Ecosystem Ecosystem
	// License is set when the lockfile itself records it (npm v7+, Composer).
	License string
	// InstallScript is true when the lockfile records that the package runs
	// code at install time: npm v7+ "hasInstallScript", or a Composer
	// package of type "composer-plugin".
	InstallScript bool
	// Transitive is true when the lockfile shows that no project depends on
	// the package directly. False means direct, or that the lockfile does
	// not say (requirements.txt, Pipfile.lock, poetry.lock, yarn v1).
	Transitive bool
	// Dev is true when the lockfile shows that only development needs the
	// package: npm "dev", pnpm "dev" (v5, v6) or a v9 importer graph walk,
	// Pipfile.lock "develop", poetry.lock dev category or groups without
	// "main", uv.lock dev groups, Composer "packages-dev", and Bun direct
	// devDependencies. False means runtime or unknown, the safe default
	// (yarn, Cargo, Go, NuGet, Gemfile, Gradle, requirements.txt).
	Dev bool
	// Source is empty for a package from its ecosystem's registry, and
	// otherwise says where it comes from: a git repository, a URL, or a
	// file or directory on disk (see source.go). Such a package is never
	// looked up by name in registries or vulnerability databases, since
	// a package of the same name there is not the code that is installed.
	Source string `json:"source,omitempty"`
	// Registries are the registries a package without a Source downloads
	// from, as URLs without credentials: several when copies of it, or its
	// index and files, are on different ones. Empty when the lockfile does
	// not say. See RegistryKey.
	Registries []string `json:"-"`
	// Repositories are where a Packagist package's archive and source are, in
	// the form https://host/owner/name. Other registries keep the files.
	Repositories []string `json:"-"`
	// Digests are the hashes the lockfile expects of the package's archives.
	Digests []Digest `json:"-"`
}

// Lockfile is a parsed lockfile.
type Lockfile struct {
	Path      string
	Format    Format
	Ecosystem Ecosystem
	Packages  []Package
	// Tool is the program that manages the lockfile, for fix commands.
	Tool Tool
	// Warnings describe entries that were skipped, such as unpinned requirements.
	Warnings []string
}

// Format identifies a lockfile format.
type Format string

const (
	FormatNpm          Format = "package-lock.json"
	FormatYarn         Format = "yarn.lock"
	FormatPnpm         Format = "pnpm-lock.yaml"
	FormatRequirements Format = "requirements.txt"
	FormatPipfile      Format = "Pipfile.lock"
	FormatPoetry       Format = "poetry.lock"
	FormatUv           Format = "uv.lock"
	FormatGoMod        Format = "go.mod"
	FormatCargo        Format = "Cargo.lock"
	FormatGemfile      Format = "Gemfile.lock"
	FormatComposer     Format = "composer.lock"
	FormatNuGet        Format = "packages.lock.json"
	FormatBun          Format = "bun.lock"
	FormatGradle       Format = "gradle.lockfile"
)

type parser struct {
	ecosystem Ecosystem
	parse     func(data []byte) ([]Package, []string, error)
}

var parsers = map[Format]parser{
	FormatNpm:          {Npm, parseNpm},
	FormatYarn:         {Npm, parseYarn},
	FormatPnpm:         {Npm, parsePnpm},
	FormatRequirements: {PyPI, parseRequirements},
	FormatPipfile:      {PyPI, parsePipfile},
	FormatPoetry:       {PyPI, parsePoetry},
	FormatUv:           {PyPI, parseUv},
	FormatGoMod:        {Go, parseGoMod},
	FormatCargo:        {CratesIO, parseCargo},
	FormatGemfile:      {RubyGems, parseGemfile},
	FormatComposer:     {Packagist, parseComposer},
	FormatNuGet:        {NuGet, parseNuGet},
	FormatBun:          {Npm, parseBun},
	FormatGradle:       {Maven, parseGradle},
}

// Ecosystem returns the ecosystem a format belongs to.
func (f Format) Ecosystem() Ecosystem { return parsers[f].ecosystem }

// Formats lists every supported format name, sorted.
func Formats() []string {
	out := make([]string, 0, len(parsers))
	for f := range parsers {
		out = append(out, string(f))
	}
	sort.Strings(out)
	return out
}

// ParseFormat validates a user-supplied format name.
func ParseFormat(s string) (Format, error) {
	if _, ok := parsers[Format(s)]; ok {
		return Format(s), nil
	}
	if s == "npm-shrinkwrap.json" {
		return FormatNpm, nil
	}
	return "", fmt.Errorf("unknown lockfile type %q (supported: %s)", s, strings.Join(Formats(), ", "))
}

// Detect returns the format of a lockfile from its file name.
func Detect(path string) (Format, bool) {
	base := path
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json":
		return FormatNpm, true
	case "yarn.lock":
		return FormatYarn, true
	case "pnpm-lock.yaml":
		return FormatPnpm, true
	case "Pipfile.lock":
		return FormatPipfile, true
	case "poetry.lock":
		return FormatPoetry, true
	case "uv.lock":
		return FormatUv, true
	case "go.mod":
		return FormatGoMod, true
	case "Cargo.lock":
		return FormatCargo, true
	case "Gemfile.lock", "gems.locked":
		return FormatGemfile, true
	case "composer.lock":
		return FormatComposer, true
	case "packages.lock.json":
		return FormatNuGet, true
	case "bun.lock":
		return FormatBun, true
	case "gradle.lockfile", "buildscript-gradle.lockfile":
		return FormatGradle, true
	}
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ".txt") {
		// requirements.txt, dev-requirements.txt, requirements/test.txt
		dir := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
		if strings.Contains(lower, "requirements") || strings.HasSuffix(strings.TrimSuffix(dir, "/"+lower), "requirements") {
			return FormatRequirements, true
		}
	}
	return "", false
}

// Vendored reports whether a path leads through a folder of installed or
// vendored dependencies, whose lockfiles are not the project's own.
func Vendored(path string) bool {
	for part := range strings.SplitSeq(path, "/") {
		if part == "node_modules" || part == "vendor" || part == ".venv" {
			return true
		}
	}
	return false
}

// Parse parses data in the given format. An empty or missing file should be
// passed as nil data; it parses to an empty lockfile.
func Parse(path string, format Format, data []byte) (*Lockfile, error) {
	p, ok := parsers[format]
	if !ok {
		return nil, fmt.Errorf("unknown lockfile type %q", format)
	}
	lf := &Lockfile{Path: path, Format: format, Ecosystem: p.ecosystem, Tool: toolFor(format, data)}
	if len(strings.TrimSpace(string(data))) == 0 {
		return lf, nil
	}
	pkgs, warnings, err := p.parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if format == FormatRequirements {
		var included int
		if pkgs, included = dropKnownIncludes(path, pkgs); included > 0 {
			warnings = append(warnings, fmt.Sprintf("includes %s, compared only as a lockfile of its own", plural(included, "other file")))
		}
	}
	pkgs = dropOwnCode(path, pkgs)
	markUnreadable(pkgs, p.ecosystem)
	lf.Packages = dedupe(pkgs, p.ecosystem)
	lf.Warnings = append(warnings, unreadableWarnings(lf.Packages)...)
	return lf, nil
}

// maxNamed is how many unreadable entries a warning names.
const maxNamed = 3

// unreadableWarnings says which entries could not be read, whether or not the
// change is about them, by reason.
func unreadableWarnings(pkgs []Package) []string {
	byReason := map[string][]string{}
	for _, p := range pkgs {
		if why, ok := strings.CutPrefix(p.Source, Unreadable); ok {
			byReason[why] = append(byReason[why], p.Name)
		}
	}
	var out []string
	for _, why := range slices.Sorted(maps.Keys(byReason)) {
		names := slices.Compact(byReason[why])
		more := ""
		if n := len(names) - maxNamed; n > 0 {
			names, more = names[:maxNamed], fmt.Sprintf(" and %d more", n)
		}
		out = append(out, fmt.Sprintf("could not check %s (%s%s): %s", plural(len(byReason[why]), "entry"), strings.Join(names, ", "), more, why))
	}
	return out
}

// invalid says that a file could not be decoded, and at which line. It
// leaves out the decoder's own message, because decoders quote the text they
// stumble over: the file may not be a lockfile at all, and errors end up in
// public pull request comments and logs.
func invalid(what string, data []byte, err error) error {
	return fmt.Errorf("invalid %s%s", what, atLine(data, err))
}

var yamlLine = regexp.MustCompile(`\bline (\d+)`)

// atLine renders the position a decoding error carries as " at line N", or
// "" when it has none. JSON errors hold an offset into data.
func atLine(data []byte, err error) string {
	offset := int64(-1)
	var (
		syntax  *json.SyntaxError
		typ     *json.UnmarshalTypeError
		tomlErr toml.ParseError
		modErr  modfile.ErrorList
		yamlErr *yaml.TypeError
	)
	line := 0
	switch {
	case errors.As(err, &syntax):
		offset = syntax.Offset
	case errors.As(err, &typ):
		offset = typ.Offset
	case errors.As(err, &tomlErr):
		line = tomlErr.Position.Line
	case errors.As(err, &modErr) && len(modErr) > 0:
		line = modErr[0].Pos.Line
	case errors.As(err, &yamlErr), strings.HasPrefix(err.Error(), "yaml: "):
		if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
			line, _ = strconv.Atoi(m[1])
		}
	}
	if offset >= 0 && offset <= int64(len(data)) {
		line = bytes.Count(data[:offset], []byte("\n")) + 1
	}
	if line <= 0 {
		return ""
	}
	return fmt.Sprintf(" at line %d", line)
}

// markUnreadable turns packages that cannot be looked up into unreadable
// entries: those without a name or version, which no tool writes, npm packages
// without an exact version, and names or versions that hold control or
// invisible formatting characters (such as bidirectional overrides). No
// registry allows those, and printed in a terminal, a CI log or a pull
// request comment they could hide text or inject commands, so they are
// escaped.
func markUnreadable(pkgs []Package, eco Ecosystem) {
	for i := range pkgs {
		p := &pkgs[i]
		why := ""
		switch {
		case p.Name == "" || p.Version == "":
			why = "no name or version"
		case unsafeText(p.Name) || p.Source == "" && unsafeText(p.Version):
			why = "the name or version holds control or invisible characters"
		case eco == Npm && p.Source == "" && !npmExact.MatchString(p.Version):
			why = "not an exact version"
		}
		if why != "" {
			detail := p.Source
			if strings.HasPrefix(p.Source, Unreadable) {
				detail = "" // it has a reason already
			}
			u := unreadable(p.Name, p.Version, why, detail)
			p.Name, p.Version = u.Name, u.Version
			if p.Source == "" {
				p.Source = u.Source // else it is known where the entry leads
			}
		}
		if p.Source != "" {
			p.Name, p.Version, p.Source = escapeUnsafe(p.Name), escapeUnsafe(p.Version), escapeUnsafe(p.Source)
		}
	}
}

func unsafeText(s string) bool {
	for _, r := range s {
		if r == utf8.RuneError || unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

// dedupe merges duplicate name/version pairs and sorts the result.
func dedupe(pkgs []Package, eco Ecosystem) []Package {
	type key struct{ name, version string }
	idx := make(map[key]int, len(pkgs))
	out := make([]Package, 0, len(pkgs))
	for _, p := range pkgs {
		p.Ecosystem = eco
		k := key{p.Name, p.Version}
		if i, ok := idx[k]; ok {
			out[i].InstallScript = out[i].InstallScript || p.InstallScript
			out[i].Transitive = out[i].Transitive && p.Transitive // one direct copy is enough
			// Needed outside development if any occurrence is.
			out[i].Dev = out[i].Dev && p.Dev
			if out[i].License == "" {
				out[i].License = p.License
			}
			if out[i].Source == "" {
				out[i].Source = p.Source
			}
			// One copy from elsewhere must not hide behind the others.
			out[i].Registries = union(out[i].Registries, p.Registries)
			out[i].Digests = union(out[i].Digests, p.Digests)
			continue
		}
		idx[k] = len(out)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// lines splits text into lines, tolerating CRLF line endings.
func lines(data []byte) []string {
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	return strings.Split(s, "\n")
}

// SameName reports whether two names denote the same package in an
// ecosystem: PyPI names compare after PEP 503 normalization, and NuGet and
// Packagist names ignore case.
func SameName(eco Ecosystem, a, b string) bool {
	switch eco {
	case PyPI:
		return normalizePyPI(a) == normalizePyPI(b)
	case NuGet, Packagist:
		return strings.EqualFold(a, b)
	}
	return a == b
}

// normalizePyPI applies PEP 503 name normalization.
func normalizePyPI(name string) string {
	var b strings.Builder
	prevSep := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if r == '-' || r == '_' || r == '.' {
			if !prevSep {
				b.WriteByte('-')
			}
			prevSep = true
			continue
		}
		prevSep = false
		b.WriteRune(r)
	}
	return b.String()
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, word)
	}
	if len(word) > 1 && word[len(word)-1] == 'y' && !strings.ContainsRune("aeiou", rune(word[len(word)-2])) {
		return fmt.Sprintf("%d %sies", n, strings.TrimSuffix(word, "y"))
	}
	return fmt.Sprintf("%d %ss", n, word)
}
