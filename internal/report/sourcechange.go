package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/inspect"
)

// registryNote explains a non-registry flag that comes only from registries
// the lockfile did not use before, or returns "".
func registryNote(c analyze.Change) string {
	var names []string
	others := 0
	for _, s := range c.SourceChanges {
		if s.NewHost {
			names = append(names, sourceText(s.To))
			others += s.Others
		}
	}
	if len(names) == 0 || len(names) < len(c.Sources) {
		return ""
	}
	s := "downloaded from " + strings.Join(names, " and ") + ", not the public registry and new to this lockfile"
	if others > 0 {
		s += fmt.Sprintf(" (also %s)", plural(others, "other package"))
	}
	return s
}

// sourceChangedNote explains a source-changed flag.
func sourceChangedNote(c analyze.Change) string {
	var parts []string
	for _, s := range c.SourceChanges {
		if s.Moved() {
			parts = append(parts, movedNote(s, slices.Contains(c.From, s.Version)))
		}
	}
	if len(parts) == 0 {
		return "same version, different source"
	}
	return strings.Join(parts, "; ")
}

// movedNote describes a source change. A new version can only have moved to
// another repository.
func movedNote(s diff.SourceChange, sameVersion bool) string {
	out := shortLine(inspect.Sanitize(s.Version), 80)
	if sameVersion {
		out = "same version " + out
	}
	if len(s.From) > 0 {
		from := make([]string, len(s.From))
		for i, f := range s.From {
			from[i] = sourceText(f)
		}
		if sameVersion {
			out += ","
		}
		out += " now from " + sourceText(s.To) + " instead of " + strings.Join(from, " and ")
	}
	if s.DigestChanged {
		out += ", with a different digest: its content is not what was locked before"
	}
	if s.Others > 0 {
		out += fmt.Sprintf(" (also %s)", plural(s.Others, "other package"))
	}
	return out
}

func sourceText(s string) string { return shortLine(inspect.Sanitize(s), maxSource) }
