package report

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
)

// TextOptions configures Text.
type TextOptions struct {
	Color bool
	// Verbose also lists vulnerabilities that were already present.
	Verbose bool
}

// style is a terminal escape sequence of our own. Everything else that is
// written goes through Printable.
type style string

type palette struct{ bold, dim, red, yellow, green, cyan, reset style }

func newPalette(on bool) palette {
	if !on {
		return palette{}
	}
	return palette{"\x1b[1m", "\x1b[2m", "\x1b[31m", "\x1b[33m", "\x1b[32m", "\x1b[36m", "\x1b[0m"}
}

func (p palette) severity(s osv.Severity) style {
	switch s {
	case osv.Critical, osv.High:
		return p.red
	case osv.Moderate, osv.Unknown:
		return p.yellow
	}
	return ""
}

// put is fmt.Fprintf for text that comes from lockfiles, packages and
// advisories: every string among args is made printable.
func put(b *strings.Builder, format string, args ...any) {
	for i, a := range args {
		if s, ok := a.(string); ok {
			args[i] = Printable(s)
		}
	}
	fmt.Fprintf(b, format, args...)
}

// Text writes a human-readable report for a terminal.
func Text(w io.Writer, d Data, o TextOptions) error {
	p := newPalette(o.Color)
	b := &strings.Builder{}
	r := d.Result
	if len(r.Files) == 0 {
		fmt.Fprintln(b, noFiles(r))
	}
	for i, f := range r.Files {
		if i > 0 {
			b.WriteString("\n")
		}
		what := "no dependency changes"
		if len(f.Changes) > 0 {
			what = kindCounts(fileKinds(f))
		}
		put(b, "%s%s%s (%s): %s\n", p.bold, f.Path, p.reset, string(f.Ecosystem), what)
		width := 0
		for _, c := range f.Changes {
			width = max(width, utf8.RuneCountInString(changeLabel(c)))
		}
		width = min(width, 60)
		for _, c := range f.Changes {
			writeTextChange(b, c, d, o, p, width)
		}
		for _, warn := range f.Warnings {
			put(b, "  %snote: %s%s\n", p.dim, warn, p.reset)
		}
	}
	writeTextSummary(b, d, p)
	_, err := io.WriteString(w, b.String())
	return err
}

var kindLabel = map[diff.Kind]string{
	diff.Added: "+", diff.Removed: "-", diff.Upgraded: "↑", diff.Downgraded: "↓", diff.Changed: "~",
}

func writeTextChange(b *strings.Builder, c analyze.Change, d Data, o TextOptions, p palette, width int) {
	label := changeLabel(c)
	pad := max(width-utf8.RuneCountInString(label), 0)
	color := style("")
	switch c.Kind {
	case diff.Added:
		color = p.green
	case diff.Removed:
		color = p.dim
	}
	put(b, "  %s%s %s%s", color, kindLabel[c.Kind], label, p.reset)
	if c.License != "" {
		put(b, "%s%s%s%s", strings.Repeat(" ", pad+2), p.dim, c.License, p.reset)
	}
	b.WriteString("\n")
	const indent = "      "
	for _, v := range c.Introduced {
		put(b, "%s%s%s %s%s %s (%s)\n", indent, p.severity(v.Severity), strings.ToUpper(v.Severity.String()), v.ID, p.reset, vulnTitle(v), fixedNote(v))
	}
	if len(c.Introduced) > 0 && d.uncounted(c) {
		put(b, "%s%s%s%s\n", indent, p.dim, uncountedNote, p.reset)
	}
	for _, f := range otherFlags(c) {
		color := p.yellow
		switch f {
		case analyze.FlagMajor:
			color = p.cyan
		case analyze.FlagMalicious, analyze.FlagTyposquat:
			color = p.red + p.bold
		}
		put(b, "%s%s! %s%s\n", indent, color, flagNote(c, f, d.Now), p.reset)
		if f == analyze.FlagMalicious || f == analyze.FlagSuspicious {
			n := 2
			if o.Verbose {
				n = 5
			}
			for _, e := range evidenceLines(c, n) {
				put(b, "%s  %s%s%s\n", indent, p.dim, e, p.reset)
			}
		}
	}
	if c.SourcesAllowed {
		put(b, "%s%s%s (%s)%s\n", indent, p.dim, sourceNote(c), allowedNote(c), p.reset)
	}
	if len(c.Remaining) > 0 {
		if o.Verbose {
			for _, v := range c.Remaining {
				put(b, "%s%sstill affected: %s %s (%s)%s\n", indent, p.dim, v.ID, v.Severity, fixedNote(v), p.reset)
			}
		} else {
			put(b, "%s%sstill affected by %s already present before (use --verbose)%s\n", indent, p.dim, plural(len(c.Remaining), "known vulnerability"), p.reset)
		}
	}
	writeTextRemedy(b, indent, c, p)
	if len(c.Resolved) > 0 {
		var ids []string
		for _, v := range c.Resolved {
			ids = append(ids, v.ID)
		}
		put(b, "%s%sresolves %s%s\n", indent, p.green, strings.Join(ids, ", "), p.reset)
	}
}

// writeTextRemedy writes the one upgrade that fixes the most of a
// package's vulnerabilities, and what it leaves.
func writeTextRemedy(b *strings.Builder, indent string, c analyze.Change, p palette) {
	note := packageRemedyNote(c)
	if note == "" {
		return
	}
	put(b, "%s%s%s%s\n", indent, p.cyan, note, p.reset)
	if w := unfixedNote(c); w != "" {
		put(b, "%s  %s%s%s\n", indent, p.dim, w, p.reset)
	}
	if h := c.Remedy.Hint; h != "" {
		put(b, "%s  %s%s%s\n", indent, p.dim, h, p.reset)
	}
}

func writeTextSummary(b *strings.Builder, d Data, p palette) {
	s := Summarize(d.Result)
	r := d.Result
	b.WriteString("\n")
	if s.Changes > 0 {
		put(b, "%sSummary:%s %s in %s (%s)\n", p.bold, p.reset, plural(s.Changes, "change"), plural(s.Files, "file"), kindCounts(s.ByKind))
	}
	switch {
	case len(r.Files) == 0 && len(r.Unread) > 0:
		put(b, "  %svulnerabilities: not checked%s\n", p.dim, p.reset)
	case !r.VulnsChecked:
		put(b, "  %svulnerabilities: not checked (offline)%s\n", p.dim, p.reset)
	case s.IntroducedTotal > 0:
		put(b, "  %svulnerabilities: %d introduced (%s)%s", p.red, s.IntroducedTotal, severityCounts(s.Introduced), p.reset)
		if s.Resolved > 0 {
			put(b, ", %d resolved", s.Resolved)
		}
		if s.DevIntroduced > 0 {
			put(b, "; %d in dev dependencies", s.DevIntroduced)
			if d.RuntimeOnly {
				b.WriteString(", not counted toward the policy")
			}
		}
		b.WriteString("\n")
	case s.Resolved > 0:
		put(b, "  %svulnerabilities: none introduced, %d resolved%s\n", p.green, s.Resolved, p.reset)
	default:
		put(b, "  %svulnerabilities: none introduced%s\n", p.green, p.reset)
	}
	if n := s.ByFlag[string(analyze.FlagMalicious)]; n > 0 {
		put(b, "  %s%s with code that looks malicious: do not install before reviewing%s\n", p.red+p.bold, plural(n, "package"), p.reset)
	}
	if flags := sortedFlagCounts(s.ByFlag); len(flags) > 0 {
		put(b, "  flags: %s\n", strings.Join(flags, ", "))
	}
	if !r.CodeInspected && r.VulnsChecked {
		put(b, "  %scode inspection: skipped%s\n", p.dim, p.reset)
	}
	if !r.MetadataChecked && r.VulnsChecked {
		put(b, "  %slicense, age and deprecation checks: skipped%s\n", p.dim, p.reset)
	}
	if n := unreadNote(r); n != "" {
		put(b, "  %swarning: %s%s\n", p.yellow+p.bold, n, p.reset)
	}
	for _, n := range r.Notes {
		put(b, "  %snote: %s%s\n", p.yellow, n, p.reset)
	}
	if s.Ignored > 0 {
		put(b, "  ignored by config: %s\n", plural(s.Ignored, "finding"))
		for _, i := range r.Ignored {
			put(b, "    %s- %s: %s%s\n", p.dim, ignoredWhat(i), ignoredWhy(i), p.reset)
		}
	}
	for _, n := range r.ConfigChanges {
		put(b, "  %swarning: %s%s\n", p.yellow+p.bold, n, p.reset)
	}
	if len(d.Violations) > 0 {
		put(b, "\n%sFAILED%s (%s): %s\n", p.red+p.bold, p.reset, PolicyLabel(d), plural(len(d.Violations), "problem"))
		for _, v := range d.Violations {
			put(b, "  - %s\n", v)
		}
	}
}
