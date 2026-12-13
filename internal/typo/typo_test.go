package typo

import (
	"bufio"
	"os"
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

func TestCheck(t *testing.T) {
	cases := []struct {
		eco    lockfile.Ecosystem
		name   string
		target string // "" means not a lookalike
	}{
		{lockfile.Npm, "yarsg", "yargs"},
		{lockfile.Npm, "lodahs", "lodash"},
		{lockfile.Npm, "expresss", "express"},
		{lockfile.Npm, "reactdom", "react-dom"},
		{lockfile.Npm, "types-node", "@types/node"},
		{lockfile.Npm, "@evil/lodash", "lodash"},
		{lockfile.PyPI, "reqeusts", "requests"},
		{lockfile.PyPI, "req7ests", "requests"},
		{lockfile.PyPI, "cryptograohy", "cryptography"},
		{lockfile.PyPI, "python-dateutil", ""}, // popular itself
		{lockfile.PyPI, "Python_Dateutil", ""}, // same name under PyPI rules
		{lockfile.PyPI, "pythondateutil", "python-dateutil"},
		{lockfile.PyPI, "urlllib3", "urllib3"},
		{lockfile.PyPI, "nump0", "numpy"},
		{lockfile.PyPI, "numpy", ""},
		{lockfile.CratesIO, "serde-json", ""}, // same crate name as serde_json
		{lockfile.CratesIO, "sedre", "serde"},
		{lockfile.Npm, "ms", ""},
		{lockfile.Npm, "a-totally-new-name-xyz", ""},
		{lockfile.Go, "github.com/x/y", ""},
	}
	for _, c := range cases {
		m, ok := Check(c.eco, c.name)
		if c.target == "" {
			if ok {
				t.Errorf("Check(%s, %q) = %q (%s), want no match", c.eco, c.name, m.Target, m.How)
			}
			continue
		}
		if !ok || m.Target != c.target {
			t.Errorf("Check(%s, %q) = %q, %v; want %q", c.eco, c.name, m.Target, ok, c.target)
		}
	}
}

func TestEditDistance(t *testing.T) {
	for _, c := range []struct {
		a, b string
		d    int
	}{
		{"", "", 0}, {"a", "", 1}, {"abc", "abc", 0}, {"abc", "acb", 1}, {"abc", "abd", 1},
		{"kitten", "sitting", 3}, {"ca", "abc", 3},
	} {
		if got := editDistance(c.a, c.b); got != c.d {
			t.Errorf("editDistance(%q, %q) = %d, want %d", c.a, c.b, got, c.d)
		}
	}
}

func TestNormalize(t *testing.T) {
	if got := normalize(lockfile.PyPI, "Foo__Bar.baz"); got != "foo-bar-baz" {
		t.Errorf("normalize = %q", got)
	}
}

// TestEvaluateNames measures the check on real malicious package names and
// on names of real, less popular packages. It runs only when
// DEPDELTA_TYPO_EVAL names a file of "ecosystem<TAB>name<TAB>label" lines,
// where label is "mal" or "ben".
func TestEvaluateNames(t *testing.T) {
	path := os.Getenv("DEPDELTA_TYPO_EVAL")
	if path == "" {
		t.Skip("set DEPDELTA_TYPO_EVAL to run")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	type key struct{ eco, label string }
	total, hit := map[key]int{}, map[key]int{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) != 3 {
			continue
		}
		k := key{parts[0], parts[2]}
		total[k]++
		if m, ok := Check(lockfile.Ecosystem(parts[0]), parts[1]); ok {
			hit[k]++
			if os.Getenv("DEPDELTA_EVAL_SHOW") != "" && k.label == "ben" {
				t.Logf("false alarm: %s %s -> %s (%s)", parts[0], parts[1], m.Target, m.How)
			}
		}
	}
	for k, n := range total {
		t.Logf("%-5s %-4s n=%5d flagged=%5.1f%%", k.eco, k.label, n, 100*float64(hit[k])/float64(n))
	}
}
