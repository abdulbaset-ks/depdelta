package report

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
	"github.com/abdulbaset-ks/depdelta/internal/osv"
)

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	golden(t, "sample.sarif", buf.Bytes())
	log := validateSARIF(t, buf.Bytes())

	run := log["runs"].([]any)[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "depdelta" || driver["version"] != "v0.0.0-test" || driver["informationUri"] != toolURI {
		t.Errorf("driver: %v", driver)
	}
	// Introduced vulnerabilities and flags are reported; the remaining qs
	// vulnerability, the resolved lodash one and the major bump are not.
	var got []string
	for _, r := range run["results"].([]any) {
		res := r.(map[string]any)
		got = append(got, res["ruleId"].(string)+" "+res["properties"].(map[string]any)["package"].(string))
	}
	want := []string{
		"install-script esbuild",
		"GHSA-rv95-896h-c2vc express",
		"recent left-pad",
		"license-changed left-pad",
		"typosquat lodahs",
		"malicious-code @scope/ui-kit",
		"provenance-lost @scope/ui-kit",
		"new-publisher @scope/ui-kit",
		"GHSA-9crc-q9x8-hgqq vitest",
		"GO-2025-0001 golang.org/x/net",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("results:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSARIFEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(&buf, Data{Result: &analyze.Result{VulnsChecked: true, Notes: []string{"OSV was slow"}}, Now: now}); err != nil {
		t.Fatal(err)
	}
	validateSARIF(t, buf.Bytes())
	out := buf.String()
	if !strings.Contains(out, `"results": []`) || !strings.Contains(out, `"rules": []`) {
		t.Errorf("empty SARIF should use [] not null:\n%s", out)
	}
	if !strings.Contains(out, `"toolExecutionNotifications"`) || !strings.Contains(out, "OSV was slow") {
		t.Errorf("notes should become notifications:\n%s", out)
	}
}

func TestSARIFUntrustedText(t *testing.T) {
	// Package names and advisory text come from outside; control and
	// bidirectional characters must not reach Code Scanning.
	d := Data{Now: now, Result: &analyze.Result{Files: []analyze.File{{
		Path: `sub\package-lock.json`, Ecosystem: lockfile.Npm,
		Changes: []analyze.Change{{Name: "evil\u202epkg", Kind: diff.Added, To: []string{"1.0.0"},
			Introduced: []analyze.Vuln{{Vuln: osv.Vuln{ID: "GHSA-x", Summary: "bad\x1b[31m thing", Aliases: []string{"CVE-\u202e1"}, Severity: osv.Critical, Score: 9.81}, Versions: []string{"1.0.0"}}},
			Flags:      []analyze.Flag{analyze.FlagVulnerable, analyze.FlagInstallScript}}},
	}}}}
	var buf bytes.Buffer
	if err := SARIF(&buf, d); err != nil {
		t.Fatal(err)
	}
	validateSARIF(t, buf.Bytes())
	var log struct {
		Runs []struct {
			Results []struct{ Message struct{ Text string } }
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	for _, r := range log.Runs[0].Results {
		if strings.ContainsAny(r.Message.Text, "\u202e\x1b") {
			t.Errorf("message keeps unsafe characters: %q", r.Message.Text)
		}
	}
	// Nothing else in the file, such as rule text or result properties,
	// may carry them either (JSON escapes them as \u202e and \u001b).
	if out := buf.String(); strings.Contains(out, `\u202e`) || strings.Contains(out, `\u001b`) || strings.ContainsAny(out, "\u202e\x1b") {
		t.Errorf("SARIF keeps unsafe characters:\n%s", out)
	}
	if !strings.Contains(buf.String(), `"security-severity": "9.8"`) || !strings.Contains(buf.String(), `"uri": "sub/package-lock.json"`) {
		t.Errorf("score or URI not as expected:\n%s", buf.String())
	}
}

func TestSARIFLevels(t *testing.T) {
	for _, c := range []struct {
		sev       osv.Severity
		score     float64
		level     string
		secSevers string
	}{
		{osv.Critical, 0, "error", "9.5"},
		{osv.High, 7.5, "error", "7.5"},
		{osv.Moderate, 0, "warning", "5.5"},
		{osv.Low, 3.1, "note", "3.1"},
		{osv.Unknown, 0, "warning", ""},
	} {
		v := analyze.Vuln{Vuln: osv.Vuln{Severity: c.sev, Score: c.score}}
		if got := vulnLevel(c.sev); got != c.level {
			t.Errorf("vulnLevel(%v) = %q, want %q", c.sev, got, c.level)
		}
		if got := securitySeverity(v); got != c.secSevers {
			t.Errorf("securitySeverity(%v, %v) = %q, want %q", c.sev, c.score, got, c.secSevers)
		}
	}
}

func TestSARIFFingerprint(t *testing.T) {
	a := fingerprint("GHSA-x", "web/package-lock.json", "express")
	for _, c := range []struct {
		rule, path, pkg string
		same            bool
	}{
		{"GHSA-x", `web\package-lock.json`, "express", true},
		{"GHSA-x", "./web/package-lock.json", "express", true},
		{"GHSA-y", "web/package-lock.json", "express", false},
		{"GHSA-x", "package-lock.json", "express", false},
		{"GHSA-x", "web/package-lock.json", "expres", false},
	} {
		if got := fingerprint(c.rule, c.path, c.pkg); (got == a) != c.same {
			t.Errorf("fingerprint(%q, %q, %q) same = %v, want %v", c.rule, c.path, c.pkg, got == a, c.same)
		}
	}
}

// validateSARIF checks the parts of the SARIF 2.1.0 schema that Code
// Scanning relies on: required properties, allowed level values, rule
// references, relative URIs and unique fingerprints.
func validateSARIF(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var log map[string]any
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if log["version"] != "2.1.0" {
		t.Errorf("version = %v, want 2.1.0", log["version"])
	}
	if s, _ := log["$schema"].(string); !strings.Contains(s, "sarif") {
		t.Errorf("$schema = %q", s)
	}
	runs, ok := log["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("runs must be an array with one run: %v", log["runs"])
	}
	run := runs[0].(map[string]any)
	tool, _ := run["tool"].(map[string]any)
	driver, _ := tool["driver"].(map[string]any)
	if name, _ := driver["name"].(string); name == "" {
		t.Fatal("tool.driver.name is required")
	}
	levels := map[string]bool{"none": true, "note": true, "warning": true, "error": true}
	rules, ok := driver["rules"].([]any)
	if !ok {
		t.Fatal("tool.driver.rules must be an array")
	}
	ruleIDs := map[string]int{}
	for i, r := range rules {
		rule := r.(map[string]any)
		id, _ := rule["id"].(string)
		if id == "" {
			t.Errorf("rule %d has no id", i)
		}
		if _, dup := ruleIDs[id]; dup {
			t.Errorf("rule %s appears twice", id)
		}
		ruleIDs[id] = i
		for _, k := range []string{"shortDescription", "fullDescription", "help"} {
			if text, _ := rule[k].(map[string]any)["text"].(string); text == "" {
				t.Errorf("rule %s: %s.text is required", id, k)
			}
		}
		if lvl := rule["defaultConfiguration"].(map[string]any)["level"].(string); !levels[lvl] {
			t.Errorf("rule %s: invalid level %q", id, lvl)
		}
		props, _ := rule["properties"].(map[string]any)
		if s, ok := props["security-severity"]; ok {
			f, err := strconv.ParseFloat(s.(string), 64)
			if err != nil || f < 0 || f > 10 {
				t.Errorf("rule %s: security-severity %v must be a number from 0 to 10 in a string", id, s)
			}
		}
	}
	results, ok := run["results"].([]any)
	if !ok {
		t.Fatal("results must be an array")
	}
	fingerprints := map[string]bool{}
	for i, r := range results {
		res := r.(map[string]any)
		id, _ := res["ruleId"].(string)
		if idx, ok := ruleIDs[id]; !ok || res["ruleIndex"].(float64) != float64(idx) {
			t.Errorf("result %d: ruleId %q / ruleIndex %v do not match a rule", i, id, res["ruleIndex"])
		}
		if lvl, _ := res["level"].(string); !levels[lvl] {
			t.Errorf("result %d: invalid level %q", i, lvl)
		}
		msg, _ := res["message"].(map[string]any)
		if text, _ := msg["text"].(string); text == "" {
			t.Errorf("result %d: message.text is required", i)
		}
		locs, _ := res["locations"].([]any)
		if len(locs) != 1 {
			t.Fatalf("result %d: want one location", i)
		}
		phys := locs[0].(map[string]any)["physicalLocation"].(map[string]any)
		uri, _ := phys["artifactLocation"].(map[string]any)["uri"].(string)
		if uri == "" || strings.HasPrefix(uri, "/") || strings.Contains(uri, `\`) {
			t.Errorf("result %d: uri %q must be relative with forward slashes", i, uri)
		}
		if u, err := url.Parse(uri); err != nil || u.Scheme != "" || u.Fragment != "" || u.RawQuery != "" {
			t.Errorf("result %d: uri %q is not a plain relative path reference", i, uri)
		}
		if line, _ := phys["region"].(map[string]any)["startLine"].(float64); line < 1 {
			t.Errorf("result %d: startLine must be 1 or more", i)
		}
		fp, _ := res["partialFingerprints"].(map[string]any)[fingerprintKey].(string)
		if fp == "" || fingerprints[fp] {
			t.Errorf("result %d: fingerprint %q missing or not unique", i, fp)
		}
		fingerprints[fp] = true
	}
	return log
}

func TestSARIFURI(t *testing.T) {
	for _, c := range []struct{ path, want string }{
		{"package-lock.json", "package-lock.json"},
		{`web\app\package-lock.json`, "web/app/package-lock.json"},
		{"./Cargo.lock", "Cargo.lock"},
		{"a #b/package-lock.json", "a%20%23b/package-lock.json"},
		{"x%20y/go.sum", "x%2520y/go.sum"},
		{"q?/poetry.lock", "q%3F/poetry.lock"},
	} {
		if got := sarifURI(c.path); got != c.want {
			t.Errorf("sarifURI(%q) = %q, want %q", c.path, got, c.want)
		}
	}
	// Escaping is for the URI only; the fingerprint keeps using the path.
	if fingerprint("r", "a b/package-lock.json", "p") == fingerprint("r", "a%20b/package-lock.json", "p") {
		t.Error("fingerprints of different paths should differ")
	}
}
