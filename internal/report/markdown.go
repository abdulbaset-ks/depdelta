package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/inspect"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
	"github.com/abdulbaset-ks/depdelta/internal/version"
)

// Marker is the first line of every Markdown report, so the GitHub Action
// can find and update its own comment.
const Marker = "<!-- depdelta -->"

// maxMarkdown keeps reports under GitHub's 65,536 character comment limit.
const maxMarkdown = 60000

// Markdown writes a report suitable for a pull request comment or a GitHub
// Actions job summary.
func Markdown(w io.Writer, d Data) error {
	var out string
	for _, limit := range []int{-1, 300, 100, 30, 0} {
		out = renderMarkdown(d, limit)
		if len(out) <= maxMarkdown {
			break
		}
	}
	_, err := io.WriteString(w, cutMarkdown(out, maxMarkdown))
	return err
}

var kindIcon = map[diff.Kind]string{
	diff.Added: "➕", diff.Removed: "➖", diff.Upgraded: "⬆️", diff.Downgraded: "⬇️", diff.Changed: "🔀",
}

var severityIcon = map[string]string{
	"critical": "🔴", "high": "🟠", "moderate": "🟡", "low": "⚪", "unknown": "⚫",
}

// renderMarkdown renders the report. rowLimit caps rows per table; -1 means
// no limit.
func renderMarkdown(d Data, rowLimit int) string {
	b := &strings.Builder{}
	r := d.Result
	s := Summarize(r)
	b.WriteString(Marker + "\n")
	b.WriteString("### 📦 Dependency changes\n\n")
	for _, n := range r.ConfigChanges {
		fmt.Fprintf(b, "> [!WARNING]\n> **Policy changed:** %s.\n\n", esc(n))
	}

	if n := unreadNote(r); n != "" {
		fmt.Fprintf(b, "> [!WARNING]\n> **Not checked:** %s.\n\n", esc(shortLine(n, maxNote)))
	}

	if s.Changes == 0 {
		if len(r.Files) == 0 {
			b.WriteString(noFiles(r) + "\n\n")
		} else {
			b.WriteString("Lockfiles changed, but no dependency versions did.\n\n")
		}
	} else {
		switch {
		case s.ByFlag[string(analyze.FlagMalicious)] > 0:
			fmt.Fprintf(b, "> [!CAUTION]\n> **%s code that looks malicious.** Review before merging or installing.\n\n",
				pluralVerb(s.ByFlag[string(analyze.FlagMalicious)], "package has", "packages have"))
		case !r.VulnsChecked:
			b.WriteString("> [!NOTE]\n> Vulnerabilities were not checked (offline mode).\n\n")
		case s.IntroducedTotal > 0:
			fmt.Fprintf(b, "> [!CAUTION]\n> **This change adds %s** (%s)", plural(s.IntroducedTotal, "known vulnerability"), severityCounts(s.Introduced))
			if s.Resolved > 0 {
				fmt.Fprintf(b, " and resolves %d", s.Resolved)
			}
			b.WriteString(".")
			if s.DevIntroduced > 0 {
				fmt.Fprintf(b, " %s in dev dependencies", pluralVerb(s.DevIntroduced, "is", "are"))
				if d.RuntimeOnly {
					b.WriteString(" and not counted toward the policy")
				}
				b.WriteString(".")
			}
			b.WriteString("\n\n")
		case s.Flagged > 0:
			fmt.Fprintf(b, "> [!WARNING]\n> No new known vulnerabilities, but %s worth a look.", plural(s.Flagged, "package"))
			if s.Resolved > 0 {
				fmt.Fprintf(b, " Resolves %s.", plural(s.Resolved, "vulnerability"))
			}
			b.WriteString("\n\n")
		case s.Resolved > 0:
			fmt.Fprintf(b, "> [!TIP]\n> No new known vulnerabilities, and this change **resolves %s**.\n\n", plural(s.Resolved, "vulnerability"))
		default:
			b.WriteString("> [!TIP]\n> No new known vulnerabilities.\n\n")
		}
		fmt.Fprintf(b, "**%s** in %s: %s", plural(s.Changes, "change"), plural(s.Files, "file"), kindCounts(s.ByKind))
		if flags := sortedFlagCounts(s.ByFlag); len(flags) > 0 {
			fmt.Fprintf(b, " · flags: %s", strings.Join(flags, ", "))
		}
		b.WriteString("\n\n")
	}

	if len(d.Violations) > 0 {
		fmt.Fprintf(b, "❌ **Check failed** (`%s`): %s\n\n", PolicyLabel(d), plural(len(d.Violations), "problem"))
	}

	writeAttention(b, d, rowLimit)
	writeFixes(b, d, rowLimit)

	for _, f := range r.Files {
		fmt.Fprintf(b, "#### %s (%s)\n\n", code(shortLine(f.Path, maxSource)), f.Ecosystem)
		if len(f.Changes) == 0 {
			b.WriteString("No dependency changes.\n\n")
		} else {
			open := ""
			if len(f.Changes) <= 10 {
				open = " open"
			}
			fmt.Fprintf(b, "<details%s><summary>%s: %s</summary>\n\n", open, plural(len(f.Changes), "change"), kindCounts(fileKinds(f)))
			b.WriteString("| | Package | Version | License | Notes |\n|---|---|---|---|---|\n")
			for i, c := range f.Changes {
				if rowLimit >= 0 && i >= rowLimit {
					fmt.Fprintf(b, "| | *…and %d more* | | | |\n", len(f.Changes)-i)
					break
				}
				fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n", kindIcon[c.Kind], mdPackage(c), mdVersions(c), cell(c.License, maxSource), cell(changeNotes(c, d), maxNote))
			}
			b.WriteString("\n</details>\n\n")
		}
		for _, warn := range f.Warnings {
			fmt.Fprintf(b, "<sub>Note: %s</sub><br>\n", esc(warn))
		}
		if len(f.Warnings) > 0 {
			b.WriteString("\n")
		}
	}
	for _, n := range r.Notes {
		fmt.Fprintf(b, "> [!NOTE]\n> %s\n\n", esc(n))
	}
	writeIgnored(b, r, s, rowLimit)
	sources := "vulnerability data from [OSV.dev](https://osv.dev)"
	if !r.VulnsChecked {
		sources = "offline mode"
	}
	if r.MetadataChecked {
		sources += ", package metadata from [deps.dev](https://deps.dev)"
	}
	if r.CodeInspected {
		sources += ", code inspected from the package registries"
	}
	fmt.Fprintf(b, "<sub>Generated by [depdelta](https://github.com/abdulbaset-ks/depdelta) %s · %s</sub>\n", esc(version.Version), sources)
	return b.String()
}

func writeAttention(b *strings.Builder, d Data, rowLimit int) {
	type row struct {
		pkg, change, finding string
		rank                 int // higher sorts first
	}
	var rows []row
	for _, f := range d.Result.Files {
		for _, c := range f.Changes {
			pkg := mdPackage(c)
			if len(d.Result.Files) > 1 {
				pkg += "<br><sub>" + cell(f.Path, maxSource) + "</sub>"
			}
			for _, v := range c.Introduced {
				sev := v.Severity.String()
				finding := fmt.Sprintf("%s **%s** [%s](%s): %s · %s", severityIcon[sev], sev, esc(v.ID), v.URL, cell(vulnTitle(v), maxNote), cell(fixedNote(v), maxNote))
				rank := 10 + int(v.Severity)
				if d.uncounted(c) {
					finding += "<br><sub>" + esc(uncountedNote) + "</sub>"
					rank = 1 // below the findings that count, above plain warnings
				}
				rows = append(rows, row{pkg, mdVersions(c), finding, rank})
			}
			for _, fl := range otherFlags(c) {
				if fl == analyze.FlagMajor {
					continue
				}
				icon, rank := "⚠️ ", 0
				switch fl {
				case analyze.FlagMalicious:
					icon, rank = "🚨 **", 100
				case analyze.FlagTyposquat:
					icon, rank = "🎭 ", 9
				case analyze.FlagProvenanceLost:
					icon, rank = "🔓 ", 8
				case analyze.FlagSuspicious:
					rank = 5
				case analyze.FlagNotInspected:
					rank = 4
				}
				finding := icon + cell(flagNote(c, fl, d.Now), maxNote)
				if fl == analyze.FlagMalicious {
					finding = strings.Replace(finding, ":", ":**", 1)
					if !strings.Contains(finding, ":**") {
						finding += "**"
					}
				}
				if fl == analyze.FlagMalicious || fl == analyze.FlagSuspicious {
					for _, e := range evidenceLines(c, 2) {
						finding += "<br><sub>" + code(shortLine(e, 120)) + "</sub>"
					}
				}
				rows = append(rows, row{pkg, mdVersions(c), finding, rank})
			}
		}
	}
	if len(rows) == 0 {
		return
	}
	// Unknown severity ranks with high: it may well be serious.
	for i := range rows {
		if rows[i].rank == 10 {
			rows[i].rank = 10 + int(osv.High)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].rank > rows[j].rank })
	b.WriteString("#### Needs attention\n\n| Package | Version | Finding |\n|---|---|---|\n")
	for i, r := range rows {
		if rowLimit >= 0 && i >= max(rowLimit, 20) {
			fmt.Fprintf(b, "| *…and %d more* | | |\n", len(rows)-i)
			break
		}
		fmt.Fprintf(b, "| %s | %s | %s |\n", r.pkg, r.change, r.finding)
	}
	b.WriteString("\n")
}

// writeIgnored lists what the repository config suppressed, so a reviewer
// can see it and its reasons.
func writeIgnored(b *strings.Builder, r *analyze.Result, s Summary, rowLimit int) {
	if s.Ignored == 0 {
		return
	}
	fmt.Fprintf(b, "> [!NOTE]\n> **Ignored by config:** %s.\n", plural(s.Ignored, "finding"))
	for n, i := range r.Ignored {
		if rowLimit >= 0 && n >= max(rowLimit, 20) {
			fmt.Fprintf(b, "> - *…and %d more*\n", len(r.Ignored)-n)
			break
		}
		fmt.Fprintf(b, "> - %s: %s\n", cell(ignoredWhat(i), maxSource), cell(ignoredWhy(i), maxSource))
	}
	b.WriteString("\n")
}

// writeFixes gives one upgrade per vulnerable package: the smallest
// version that removes the most of its vulnerabilities, and the command.
// Packages with introduced vulnerabilities come first, in the open; the
// ones that only keep vulnerabilities already present sit in a closed
// section, since they do not fail the check.
func writeFixes(b *strings.Builder, d Data, rowLimit int) {
	var now, before []string
	for _, f := range d.Result.Files {
		for _, c := range f.Changes {
			r := c.Remedy
			if r == nil || r.Version == "" {
				continue
			}
			pkg := mdPackage(c)
			if len(d.Result.Files) > 1 {
				pkg += "<br><sub>" + cell(f.Path, maxSource) + "</sub>"
			}
			target := "**" + cell(r.Version, maxSource) + "**"
			if n := len(r.Fixes) + len(r.Unfixed); n > 1 {
				target += fmt.Sprintf(" (fixes %d of %d)", len(r.Fixes), n)
			}
			if r.Transitive {
				target += "<br><sub>transitive dependency</sub>"
			}
			how := "—"
			if r.Command != "" {
				how = code(shortLine(r.Command, maxSource))
			}
			var notes []string
			if w := unfixedNote(c); w != "" {
				notes = append(notes, cell(w, maxNote))
			}
			if r.Hint != "" {
				notes = append(notes, cell(r.Hint, maxNote))
			}
			if len(notes) > 0 {
				how += "<br><sub>" + strings.Join(notes, " · ") + "</sub>"
			}
			row := fmt.Sprintf("| %s | %s | %s | %s |", pkg, mdVersions(c), target, how)
			if len(c.Introduced) > 0 {
				now = append(now, row)
			} else {
				before = append(before, row)
			}
		}
	}
	table := func(rows []string) {
		b.WriteString("| Package | Version | Upgrade to | Command |\n|---|---|---|---|\n")
		for i, r := range rows {
			if rowLimit >= 0 && i >= max(rowLimit, 20) {
				fmt.Fprintf(b, "| *…and %d more* | | | |\n", len(rows)-i)
				break
			}
			b.WriteString(r + "\n")
		}
	}
	if len(now) > 0 {
		b.WriteString("**How to fix**\n\n")
		table(now)
		b.WriteString("\n")
	}
	if len(before) > 0 {
		fmt.Fprintf(b, "<details><summary>How to fix %s with vulnerabilities already present before this change</summary>\n\n", plural(len(before), "package"))
		table(before)
		b.WriteString("\n</details>\n\n")
	}
}

// mdPackage renders a package name for a table cell, marking dev-only
// changes.
func mdPackage(c analyze.Change) string {
	if c.Dev {
		return code(shortLine(c.Name, maxSource)) + " <sub>dev</sub>"
	}
	return code(shortLine(c.Name, maxSource))
}

// maxNote bounds the length of a note or finding in a table cell.
const maxNote = 500

// cell shortens untrusted text to n characters and escapes it for a table
// cell.
func cell(s string, n int) string {
	return esc(shortLine(s, n))
}

// mdVersions renders the version transition of a change for a table cell.
// Each side is shortened, since a non-registry version is a URL or path
// of any length.
func mdVersions(c analyze.Change) string {
	if len(c.From) > 0 {
		c.From = []string{shortLine(strings.Join(c.From, ", "), maxSource)}
	}
	if len(c.To) > 0 {
		c.To = []string{shortLine(strings.Join(c.To, ", "), maxSource)}
	}
	return esc(versions(c))
}

// cutNote ends a report that cutMarkdown had to shorten.
const cutNote = "> [!WARNING]\n> This report was too long for a comment and was cut short. Run depdelta with `--format json` or `--format text` for the full report.\n"

// cutMarkdown is the last resort when a report is still over n bytes with
// the fewest rows: it cuts at a line boundary, closes any open details
// section and adds a note.
func cutMarkdown(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for {
		s = s[:strings.LastIndexByte(s, '\n')+1]
		open := max(strings.Count(s, "<details")-strings.Count(s, "</details>"), 0)
		tail := strings.Repeat("\n</details>\n", open) + "\n" + cutNote
		if len(s)+len(tail) <= n {
			return s + tail
		}
		s = s[:len(s)-1] // drop the last line too
	}
}

func changeNotes(c analyze.Change, d Data) string {
	var notes []string
	if n := len(c.Introduced); n > 0 {
		note := plural(n, "new vulnerability")
		if d.uncounted(c) {
			note += " (dev, not counted)"
		}
		notes = append(notes, note)
	}
	if c.HasFlag(analyze.FlagMajor) {
		notes = append(notes, "major bump")
	}
	if n := len(c.Resolved); n > 0 {
		notes = append(notes, "resolves "+plural(n, "vulnerability"))
	}
	if n := len(c.Remaining); n > 0 {
		notes = append(notes, fmt.Sprintf("still affected by %d", n))
	}
	for _, f := range otherFlags(c) {
		if f != analyze.FlagMajor {
			notes = append(notes, string(f))
		}
	}
	if c.SourcesAllowed {
		notes = append(notes, allowedNote(c))
	}
	return strings.Join(notes, ", ")
}

// esc makes untrusted text (advisory summaries, file paths) inert inside a
// Markdown table cell: no formatting, links, HTML or @-mentions.
func esc(s string) string {
	s = inspect.Sanitize(strings.Join(strings.Fields(s), " "))
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '`', '*', '_', '[', ']', '(', ')', '#', '!', '|', '~', '{', '}':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '@':
			b.WriteString("@\u200b") // zero-width space prevents mentions
		default:
			b.WriteRune(r)
		}
	}
	// Break URLs, which GitHub links automatically, with zero-width spaces.
	return autolinks.Replace(b.String())
}

var autolinks = strings.NewReplacer("://", ":\u200b//", "www.", "www\u200b.", "WWW.", "WWW\u200b.", "Www.", "Www\u200b.")

// code renders a name as inline code, which needs no escaping inside.
func code(s string) string {
	s = strings.NewReplacer("`", "'", "|", "/", "\r", " ", "##[", "# #[").Replace(s)
	return "`" + inspect.Sanitize(s) + "`"
}

func pluralVerb(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func shortLine(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
