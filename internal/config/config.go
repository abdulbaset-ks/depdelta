// Package config reads the repository config file, .depdelta.yml.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/inspect"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
)

// Names are the file names looked for in the repository root, in order.
var Names = []string{".depdelta.yml", ".depdelta.yaml"}

// Config is the parsed config file.
type Config struct {
	// Path is where the config was read from, for messages.
	Path string
	// FailOn is a single severity, "none", or "" when not set.
	FailOn string
	// FailOnFlags are flag names that fail the run.
	FailOnFlags []string
	// VulnerabilityScope is "all", "runtime", or "" when not set. With
	// "runtime", vulnerabilities in dev-only changes do not fail the run.
	VulnerabilityScope string
	Licenses           analyze.LicensePolicy
	// Sources are the non-registry sources the project trusts.
	Sources analyze.SourcePolicy
	Ignore  []Ignore
}

// Ignore is one entry of the ignore list.
type Ignore struct {
	analyze.Ignore
	// Until is the last day the entry applies; zero means it never expires.
	Until time.Time
	// Line is where the entry starts in the file.
	Line int
}

// Find looks for a config file in dir and returns its path, or "" when
// there is none. Having both spellings is an error, so one is not silently
// ignored.
func Find(dir string) (string, error) {
	var found []string
	for _, name := range Names {
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); err == nil {
			found = append(found, p)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
	}
	if len(found) > 1 {
		return "", fmt.Errorf("both %s and %s exist; keep one", Names[0], Names[1])
	}
	if len(found) == 0 {
		return "", nil
	}
	return found[0], nil
}

// Error is a config that cannot be understood.
type Error struct {
	Name string // how the file is called in messages
	Line int    // 0 when Msg says it, or it is not known
	Msg  string // may quote the file
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s:%d: %s", e.Name, e.Line, e.Msg)
	}
	return e.Name + ": " + e.Msg
}

// Load reads and parses a config file. name is how the file is called in
// error messages.
func Load(path, name string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(name, data)
}

// Parse reads a config from YAML. Unknown keys are errors, so a typo does
// not silently turn a check off.
func Parse(name string, data []byte) (*Config, error) {
	c := &Config{Path: name}
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, &Error{Name: name, Msg: strings.TrimPrefix(err.Error(), "yaml: ")}
	}
	// Only the first document is used, so another non-empty one after a
	// "---" would be silently ignored.
	for {
		var extra yaml.Node
		err := dec.Decode(&extra)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, &Error{Name: name, Msg: strings.TrimPrefix(err.Error(), "yaml: ")}
		}
		if !emptyDoc(&extra) {
			return nil, &Error{name, extra.Content[0].Line, "a second YAML document (after \"---\") would be ignored; keep the whole config in one"}
		}
	}
	if emptyDoc(&doc) {
		return c, nil // an empty file, or only comments
	}
	p := parser{name: name}
	root := doc.Content[0]
	err := p.mapping(root, "the top level", map[string]func(*yaml.Node) error{
		"fail-on": func(n *yaml.Node) error {
			s, err := p.str(n, "fail-on")
			if err != nil {
				return err
			}
			c.FailOn, err = p.severity(n, s)
			return err
		},
		"fail-on-flags": func(n *yaml.Node) error {
			list, err := p.list(n, "fail-on-flags")
			if err != nil {
				return err
			}
			for i, f := range list {
				if err := p.flag(n.Content[i], f); err != nil {
					return err
				}
				c.FailOnFlags = append(c.FailOnFlags, strings.ToLower(f))
			}
			return nil
		},
		"vulnerability-scope": func(n *yaml.Node) error {
			s, err := p.str(n, "vulnerability-scope")
			if err != nil {
				return err
			}
			if _, err := analyze.ParseScope(s); err != nil || s == "" {
				return p.errorf(n, "vulnerability-scope: unknown value %q (use all, or runtime to leave vulnerabilities in dev dependencies out of fail-on)", s)
			}
			c.VulnerabilityScope = strings.ToLower(s)
			return nil
		},
		"licenses": func(n *yaml.Node) error {
			return p.mapping(n, "licenses", map[string]func(*yaml.Node) error{
				"allow": func(n *yaml.Node) (err error) {
					c.Licenses.Allow, err = p.list(n, "licenses.allow")
					return err
				},
				"deny": func(n *yaml.Node) (err error) {
					c.Licenses.Deny, err = p.list(n, "licenses.deny")
					return err
				},
			})
		},
		"sources": func(n *yaml.Node) error {
			return p.mapping(n, "sources", map[string]func(*yaml.Node) error{
				"allow": func(n *yaml.Node) error {
					list, err := p.list(n, "sources.allow")
					if err != nil {
						return err
					}
					for i, s := range list {
						pat, err := analyze.ParseSourcePattern(s)
						if err != nil {
							return p.errorf(n.Content[i], "sources.allow: %v", err)
						}
						c.Sources.Allow = append(c.Sources.Allow, pat)
					}
					return nil
				},
			})
		},
		"ignore": func(n *yaml.Node) error {
			if n.Kind != yaml.SequenceNode {
				return p.errorf(n, "ignore must be a list of entries")
			}
			for _, item := range n.Content {
				e, err := p.ignore(item)
				if err != nil {
					return err
				}
				c.Ignore = append(c.Ignore, e)
			}
			return nil
		},
	})
	if err != nil {
		return nil, err
	}
	if slices.Contains(c.FailOnFlags, string(analyze.FlagLicenseDenied)) && c.Licenses.Empty() {
		return nil, &Error{Name: name, Msg: "fail-on-flags has license-denied but there is no licenses section to deny anything"}
	}
	return c, nil
}

// emptyDoc reports whether a YAML document holds nothing.
func emptyDoc(doc *yaml.Node) bool {
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return true
	}
	root := doc.Content[0]
	return root.Kind == yaml.ScalarNode && root.Tag == "!!null"
}

// FailOnValue combines fail-on and fail-on-flags into a --fail-on value.
func (c *Config) FailOnValue() string {
	var parts []string
	if c.FailOn != "" {
		parts = append(parts, c.FailOn)
	}
	parts = append(parts, c.FailOnFlags...)
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ",")
}

// ActiveIgnores returns the entries that still apply on the given day, and
// a warning for each one that has expired.
func (c *Config) ActiveIgnores(now time.Time) ([]analyze.Ignore, []string) {
	y, m, d := now.UTC().Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	var active []analyze.Ignore
	var warnings []string
	for _, e := range c.Ignore {
		if !e.Until.IsZero() && today.After(e.Until) {
			warnings = append(warnings, fmt.Sprintf("%s:%d: ignore entry for %s expired on %s and no longer applies (reason was: %s)",
				c.Path, e.Line, inspect.Sanitize(e.subject()), e.Expires, inspect.Sanitize(e.Reason)))
			continue
		}
		active = append(active, e.Ignore)
	}
	return active, warnings
}

// subject names what an entry ignores, for messages.
func (e Ignore) subject() string {
	var parts []string
	if e.ID != "" {
		parts = append(parts, e.ID)
	}
	if e.Package != "" {
		pkg := e.Package
		if e.Version != "" {
			pkg += " " + e.Version
		}
		if e.ID != "" {
			pkg = "in " + pkg
		}
		parts = append(parts, pkg)
	}
	if e.Ecosystem != "" {
		parts = append(parts, "("+e.Ecosystem+")")
	}
	return strings.Join(parts, " ")
}

type parser struct{ name string }

func (p parser) errorf(n *yaml.Node, format string, args ...any) error {
	return &Error{p.name, n.Line, fmt.Sprintf(format, args...)}
}

// mapping calls the handler for each key and rejects unknown or repeated keys.
func (p parser) mapping(n *yaml.Node, where string, keys map[string]func(*yaml.Node) error) error {
	if n.Kind != yaml.MappingNode {
		return p.errorf(n, "%s must be a mapping of keys to values", where)
	}
	var known []string
	for k := range keys {
		known = append(known, k)
	}
	slices.Sort(known)
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		handle, ok := keys[k.Value]
		if !ok {
			return p.errorf(k, "unknown key %q in %s (known keys: %s)", k.Value, where, strings.Join(known, ", "))
		}
		if seen[k.Value] {
			return p.errorf(k, "key %q is repeated in %s", k.Value, where)
		}
		seen[k.Value] = true
		if err := handle(v); err != nil {
			return err
		}
	}
	return nil
}

func (p parser) str(n *yaml.Node, key string) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return "", p.errorf(n, "%s must be a single value", key)
	}
	return strings.TrimSpace(n.Value), nil
}

func (p parser) list(n *yaml.Node, key string) ([]string, error) {
	if n.Kind != yaml.SequenceNode {
		return nil, p.errorf(n, "%s must be a list, for example [a, b]", key)
	}
	var out []string
	for _, item := range n.Content {
		s, err := p.str(item, "each item of "+key)
		if err != nil {
			return nil, err
		}
		if s == "" {
			return nil, p.errorf(item, "%s has an empty item", key)
		}
		out = append(out, s)
	}
	return out, nil
}

// severity accepts the severities of --fail-on, and "none".
func (p parser) severity(n *yaml.Node, s string) (string, error) {
	s = strings.ToLower(s)
	if s == "none" || s == "any" {
		return s, nil
	}
	if _, ok := osv.ParseSeverity(s); ok && s != "unknown" {
		return s, nil
	}
	if strings.Contains(s, ",") || p.flag(n, s) == nil {
		return "", p.errorf(n, "fail-on takes one severity; put flags under fail-on-flags")
	}
	return "", p.errorf(n, "fail-on: unknown severity %q (use none, any, low, moderate, high or critical)", s)
}

func (p parser) flag(n *yaml.Node, s string) error {
	for _, f := range analyze.AllFlags {
		if f != analyze.FlagVulnerable && strings.EqualFold(string(f), s) {
			return nil
		}
	}
	var names []string
	for _, f := range analyze.AllFlags {
		if f != analyze.FlagVulnerable {
			names = append(names, string(f))
		}
	}
	return p.errorf(n, "unknown flag %q (use one of: %s)", s, strings.Join(names, ", "))
}

func (p parser) ignore(n *yaml.Node) (Ignore, error) {
	e := Ignore{Line: n.Line}
	field := func(dst *string, key string) func(*yaml.Node) error {
		return func(v *yaml.Node) (err error) {
			*dst, err = p.str(v, "ignore."+key)
			return err
		}
	}
	err := p.mapping(n, "an ignore entry", map[string]func(*yaml.Node) error{
		"id":        field(&e.ID, "id"),
		"package":   field(&e.Package, "package"),
		"version":   field(&e.Version, "version"),
		"ecosystem": field(&e.Ecosystem, "ecosystem"),
		"reason":    field(&e.Reason, "reason"),
		"expires": func(v *yaml.Node) error {
			s, err := p.str(v, "ignore.expires")
			if err != nil {
				return err
			}
			if e.Until, err = time.Parse(time.DateOnly, s); err != nil {
				return p.errorf(v, "expires %q is not a date like 2027-01-31", s)
			}
			e.Expires = s
			return nil
		},
	})
	if err != nil {
		return e, err
	}
	switch {
	case e.ID == "" && e.Package == "":
		return e, p.errorf(n, "an ignore entry needs an id (a vulnerability) or a package")
	case e.Version != "" && e.Package == "":
		return e, p.errorf(n, "an ignore entry with a version needs a package")
	case e.Reason == "":
		return e, p.errorf(n, "the ignore entry for %s needs a reason, so others know why it is safe", e.subject())
	}
	if e.Ecosystem != "" {
		eco, ok := ecosystem(e.Ecosystem)
		if !ok {
			return e, p.errorf(n, "unknown ecosystem %q (use one of %s)", e.Ecosystem, ecosystemList())
		}
		e.Ecosystem = eco
	}
	return e, nil
}

// ecosystem normalizes an ecosystem name written in any case.
func ecosystem(s string) (string, bool) {
	for _, eco := range lockfile.Ecosystems {
		if strings.EqualFold(s, string(eco)) {
			return string(eco), true
		}
	}
	return "", false
}

func ecosystemList() string {
	var names []string
	for _, eco := range lockfile.Ecosystems {
		names = append(names, string(eco))
	}
	return strings.Join(names, ", ")
}
