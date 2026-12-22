package lockfile

import (
	"reflect"
	"strings"
	"testing"
)

func TestDecodeTOMLExact(t *testing.T) {
	type doc struct {
		Package []struct {
			Name   string         `toml:"name"`
			Source map[string]any `toml:"source"`
		} `toml:"package"`
		Metadata struct {
			Files map[string]any `toml:"files"`
		} `toml:"metadata"`
	}
	for name, c := range map[string]struct{ loose, exact string }{
		"key":           {"[[package]]\nname = \"a\"\nNAME = \"b\"\n", "[[package]]\nname = \"a\"\n"},
		"table":         {"[[package]]\nname = \"a\"\n[[Package]]\nname = \"b\"\n", "[[package]]\nname = \"a\"\n"},
		"inline table":  {"package = [{ name = \"a\", Name = \"b\" }]\n", "[[package]]\nname = \"a\"\n"},
		"only loose":    {"[[Package]]\nname = \"b\"\n", ""},
		"names of maps": {"[[package]]\nname = \"a\"\n[package.source]\nName = \"x\"\n[metadata.files]\nPackage = []\n", "[[package]]\nname = \"a\"\nsource = { Name = \"x\" }\n[metadata.files]\nPackage = []\n"},
	} {
		var got, want doc
		if err := decodeTOMLExact([]byte(c.loose), &got); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := decodeTOMLExact([]byte(c.exact), &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
}

func TestTOMLDepth(t *testing.T) {
	for data, want := range map[string]int{
		"a = 1":                                0,
		"[a]\nb = [[1], {c = [2]}]":            3,
		"a = \"[[[\"\nb = '[[' # [[[":          0,
		"a = \"\\\"[[\"\nb = [1]":              1,
		"a = \"\"\"x[[\"\"\"\"\nb = [[1]] # ]": 2,
		"a = '''[[\n'[['''\nb = [1]":           1,
		"a = [ # ]]\n[ # ]\n[1]]]":             3,
	} {
		if got := tomlDepth([]byte(data)); got != want {
			t.Errorf("%q: %d, want %d", data, got, want)
		}
	}
	for _, data := range []string{
		"a = " + strings.Repeat("[", 3_000_000),
		"a = " + strings.Repeat("{a=", 1_000_000),
		"a" + strings.Repeat(".a", 2*maxTOMLDepth) + " = 1",
	} {
		if _, err := Parse("poetry.lock", FormatPoetry, []byte(data)); err == nil {
			t.Errorf("%.20q... was read", data)
		}
	}
}
