package lockfile

import (
	"reflect"
	"strings"
	"testing"
)

// Expected results were worked out from pip's req_file.py.
func TestPipLogicalLines(t *testing.T) {
	cases := []struct {
		name, in string
		want     []string
	}{
		{"continued", "a==1 \\\n    --hash=sha256:x\nb==2\n", []string{"a==1     --hash=sha256:x", "b==2"}},
		{"joined without a space", "a==1.\\\n0\n", []string{"a==1.0"}},
		{"comment never continues", "# c \\\na==1\n", []string{"a==1"}},
		{"indented comment never continues", "  # c \\\na==1\n", []string{"a==1"}},
		{"comment after text does continue", "a==1 # c \\\nb==2\n", []string{"a==1"}},
		{"comment ends a continued line", "a==1 \\\n# c \\\nb==2\n", []string{"a==1", "b==2"}},
		{"hash inside a word", "a @ https://x/a.zip#egg=a # c\n", []string{"a @ https://x/a.zip#egg=a"}},
		{"file ends in a backslash", "a==1\\", []string{"a==1"}},
		{"blank line ends a continuation", "a==1 \\\n\nb==2", []string{"a==1", "b==2"}},
		{"line breaks", "a\rb\r\nc\vd\fe\x1cf\x1dg\x1eh\u0085i\u2028j\u2029k", strings.Split("abcdefghijk", "")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := pipLogicalLines(c.in); !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestPipDecode(t *testing.T) {
	for name, in := range map[string]string{
		"none": "a\n", "utf-8": "\xef\xbb\xbfa\n",
		"utf-16le": "\xff\xfea\x00\n\x00", "utf-16be": "\xfe\xff\x00a\x00\n",
		"utf-32le": "\xff\xfe\x00\x00a\x00\x00\x00\n\x00\x00\x00", "utf-32be": "\x00\x00\xfe\xff\x00\x00\x00a\x00\x00\x00\n",
	} {
		if got := pipDecode([]byte(in)); got != "a\n" {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := pipDecode([]byte("\xff\xfea")); got != "\ufffd" {
		t.Errorf("odd length: %q", got)
	}
}

func TestPipOptions(t *testing.T) {
	x := pipOption{"--index-url", "https://x"}
	for in, want := range map[string][]pipOption{
		"--index-url https://x": {x}, "--index-url=https://x": {x}, "-i https://x": {x}, "-ihttps://x": {x},
		"--index https://x": {x}, `--index-url "https://x"`: {x}, "--no-index -i https://x": {{"--no-index", ""}, x},
		"--ex https://x --pre": {{"--extra-index-url", "https://x"}, {"--pre", ""}},
		"-e git+https://x/y":   {{"--editable", "git+https://x/y"}},
		"--e x":                nil, "--unknown x": nil, "-i": {{"--index-url", ""}},
	} {
		if got := parsePipOptions(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}

func TestRequirementsRegistries(t *testing.T) {
	const pypi = "https://pypi.org/simple"
	for in, want := range map[string][]string{
		"": {pypi}, "-i https://u:secret@x.example/simple/\n": {"https://x.example/simple"},
		"--extra-index-url https://x.example/a\n--extra-index-url https://y.example/b\n": {pypi, "https://x.example/a", "https://y.example/b"},
		"--no-index\n--find-links https://x.example/w\n":                                 {"https://x.example/w"},
		"--no-index\n-f ./wheels\n":                                                      nil,
	} {
		lf := auditParse(t, FormatRequirements, in+"six==1.16.0 --hash=sha256:aa --hash sha256:bb\n")
		p := lf.Packages[0]
		if !reflect.DeepEqual(p.Registries, want) {
			t.Errorf("%q: got %q, want %q", in, p.Registries, want)
		}
		if !reflect.DeepEqual(p.Digests, []Digest{{Algo: "sha256", Value: "aa"}, {Algo: "sha256", Value: "bb"}}) {
			t.Errorf("digests %+v", p.Digests)
		}
	}
	if lf := auditParse(t, FormatRequirements, "# -*- coding: utf-7 -*-\nsix==1\n"); len(lf.Warnings) != 1 {
		t.Errorf("no warning about the declared encoding: %q", lf.Warnings)
	}
	if lf := auditParse(t, FormatRequirements, "# coding: utf-8\nsix==1\n"); len(lf.Warnings) != 0 {
		t.Errorf("warnings %q", lf.Warnings)
	}
}
