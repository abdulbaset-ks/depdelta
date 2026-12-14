package report

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
)

// markdown renders d and checks it fits in a comment.
func markdown(t *testing.T, d Data) string {
	t.Helper()
	var buf bytes.Buffer
	if err := Markdown(&buf, d); err != nil {
		t.Fatal(err)
	}
	if buf.Len() > maxMarkdown {
		t.Fatalf("markdown is %d bytes, limit %d", buf.Len(), maxMarkdown)
	}
	return buf.String()
}

func TestMarkdownLongCells(t *testing.T) {
	long := "https://example.com/" + strings.Repeat("a", 80000) + ".tgz"
	remedy := &analyze.PackageFix{Remedy: analyze.Remedy{Version: long, Command: "npm install x@" + long, Hint: long}}
	changes := []analyze.Change{
		{Name: "evil", Kind: diff.Added, To: []string{long}, Sources: []string{long}, License: long,
			Flags: []analyze.Flag{analyze.FlagNonRegistry}},
		{Name: "evil2", Kind: diff.Upgraded, From: []string{long, long}, To: []string{"1.0.0"}, Sources: []string{long},
			Flags: []analyze.Flag{analyze.FlagNonRegistry}},
		{Name: strings.Repeat("n", 80000), Kind: diff.Added, To: []string{"1.0.0"}, Remedy: remedy,
			Introduced: []analyze.Vuln{{Vuln: osv.Vuln{ID: "GHSA-1", Summary: long, Fixed: []string{long}, URL: "https://osv.dev/vulnerability/GHSA-1"}}}, Flags: []analyze.Flag{analyze.FlagVulnerable}},
	}
	d := Data{Result: &analyze.Result{VulnsChecked: true, Files: []analyze.File{
		{Path: "package-lock.json", Ecosystem: lockfile.Npm, Changes: changes},
		{Path: strings.Repeat("p", 80000) + "/package-lock.json", Ecosystem: lockfile.Npm, Changes: changes},
	}}, Now: now}
	out := markdown(t, d)
	if strings.Contains(out, cutNote) {
		t.Error("shortening the cells should be enough; the report was cut")
	}
	for _, line := range strings.Split(out, "\n") {
		if len(line) > 4000 {
			t.Errorf("line of %d bytes: %.200s", len(line), line)
		}
	}
	if !strings.Contains(out, "aaa…") {
		t.Error("long values should end with an ellipsis")
	}
}

func TestMarkdownCut(t *testing.T) {
	var files []analyze.File
	for i := 0; i < 2000; i++ {
		files = append(files, analyze.File{
			Path: fmt.Sprintf("%s/%04d/package-lock.json", strings.Repeat("d", 150), i), Ecosystem: lockfile.Npm,
			Changes: []analyze.Change{{Name: "x", Kind: diff.Added, To: []string{"1.0.0"}}},
		})
	}
	d := Data{Result: &analyze.Result{VulnsChecked: true, Files: files}, Now: now}
	out := markdown(t, d)
	if !strings.HasSuffix(out, cutNote) {
		t.Error("a report cut short should end with a note saying so")
	}
	if open, closed := strings.Count(out, "<details"), strings.Count(out, "</details>"); open != closed {
		t.Errorf("%d <details> but %d </details>", open, closed)
	}
}

func TestCutMarkdown(t *testing.T) {
	s := Marker + "\n<details><summary>x</summary>\n\n" + strings.Repeat("| row | row |\n", 1000) + "\n</details>\n"
	for _, n := range []int{len(cutNote) + 20, 500, 5000, len(s) - 1} {
		out := cutMarkdown(s, n)
		if len(out) > n {
			t.Errorf("cutMarkdown(%d) is %d bytes", n, len(out))
		}
		if !strings.HasSuffix(out, cutNote) {
			t.Errorf("cutMarkdown(%d) has no note", n)
		}
		if strings.Count(out, "<details") != strings.Count(out, "</details>") {
			t.Errorf("cutMarkdown(%d) leaves a details section open:\n%s", n, out)
		}
		if strings.Contains(out, "| row\n") || strings.Contains(out, "| row | \n") {
			t.Errorf("cutMarkdown(%d) cut a line in two", n)
		}
	}
	if cutMarkdown(s, len(s)) != s {
		t.Error("a report that fits should not change")
	}
}
