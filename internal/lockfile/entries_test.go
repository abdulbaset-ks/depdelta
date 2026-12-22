package lockfile

import (
	"reflect"
	"strings"
	"testing"
)

func TestSourceFor(t *testing.T) {
	const sha = "0123456789012345678901234567890123456789"
	for ref, want := range map[string]string{
		"https://host.example/a.tgz":            "https://host.example/a.tgz",
		"HTTPS://host.example/a.tgz":            "https://host.example/a.tgz",
		" ht\ntps://host.example/a.tgz ":        "https://host.example/a.tgz",
		"https:host.example/a.tgz":              "https://host.example/a.tgz",
		`https:\\host.example\a.tgz`:            "https://host.example/a.tgz",
		"http:////host.example/a.tgz?x=/\\":     "http://host.example/a.tgz?x=%2F%5C",
		"Git+HTTPS:/host.example/a#" + sha:      "git+https://host.example/a#" + sha,
		"GITHUB:user/repo#" + sha:               "git+https://github.com/user/repo#" + sha,
		"deploy@host.example:team/repo#" + sha:  "git+ssh://host.example/team/repo#" + sha,
		"ftp://user:pw@host.example/a.tgz":      "ftp://host.example/a.tgz",
		"new-kind:something/here?token=abc":     "new-kind:something/here",
		"new-kind:user:secret@something":        "new-kind:something",
		"FILE:../a.tgz":                         "file:../a.tgz",
		"file:../a":                             "path:../a",
		"link:../a.zip":                         "path:../a.zip",
		"../a":                                  "path:../a",
		`C:\work\a`:                             `path:C:\work\a`,
		"https://github.com/a/b/archive/v1.zip": "git+https://github.com/a/b#v1",
	} {
		if got, _ := sourceFor(ref); got != want {
			t.Errorf("sourceFor(%q) = %q, want %q", ref, got, want)
		}
	}
}

func TestNpmRef(t *testing.T) {
	for ref, want := range map[string]string{
		"user/repo":         "git+https://github.com/user/repo",
		"user/repo#v1":      "git+https://github.com/user/repo#v1",
		"a-1.0.0.tgz#0af":   "file:a-1.0.0.tgz", // Yarn's offline mirror
		"file:../a":         "path:../a",
		"npm:other@1.0.0":   "npm:other@1.0.0",
		"latest":            Unreadable + "neither a version nor a source depdelta knows",
		"../a":              Unreadable + "neither a version nor a source depdelta knows",
		"https:host/x/y.gz": "https://host/x/y.gz",
	} {
		if got, _ := npmRef(ref); got != want {
			t.Errorf("npmRef(%q) = %q, want %q", ref, got, want)
		}
	}
}

func TestYarnEntries(t *testing.T) {
	const entry = "a@^1:\n  version \"1.0.0\"\n  resolved \"https://h/a.tgz\"\n"
	want := []yarnClassicEntry{{patterns: []string{"a@^1"}, version: "1.0.0", resolved: "https://h/a.tgz"}}
	for name, data := range map[string]string{
		"as written":        "# yarn lockfile v1\n\n\n" + entry,
		"no final newline":  strings.TrimSpace(entry),
		"Windows":           strings.ReplaceAll(entry, "\n", "\r\n"),
		"quoted keys":       "\"a@^1\":\n  \"version\" \"1.0.0\"\n  \"resolved\" \"https://h/a.tgz\"\n",
		"escapes":           "\"\\u0061@^1\":\n  \"versio\\u006e\" \"1.0.0\"\n  resolved \"https:\\/\\/h/a.tgz\"\n",
		"colons":            "a@^1:\n  version: \"1.0.0\"\n  resolved: \"https://h/a.tgz\"\n",
		"the last counts":   "a@^1:\n  version \"0.9.0\"\n  version \"1.0.0\"\n  resolved \"https://h/b.tgz\"\n  resolved \"https://h/a.tgz\"\n",
		"keys share values": "a@^1:\n  x, version \"1.0.0\"\n  resolved \"https://h/a.tgz\"\n",
		"nested version":    entry + "  dependencies:\n    version \"^2\"\n    resolved \"x\"\n",
		"comment":           "a@^1: # x\n  # version \"2\"\n  version \"1.0.0\" # y\n  resolved \"https://h/a.tgz\"\n",
	} {
		got, err := parseYarnEntries(data)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for _, data := range []string{
		"a@^1\n", "a@^1 \"x\"\n", "a@^1:\n   version \"1.0.0\"\n", "a@^1:\n  version \"1\n", "a@^1:\n\tversion \"1\"\n", "<<<<<<< HEAD\n" + entry,
		"a@^1: version \"1.0.0\"\n", "a@^1:\n  version \"1.0.0\"\r resolved \"https://h/a.tgz\"\n",
		entry + "    stray \"x\"\n" + entry, "a@^1:" + strings.Repeat("a:", 1_000_000),
	} {
		if got, err := parseYarnEntries(data); err == nil {
			t.Errorf("%.40q: %+v, want an error", data, got)
		}
	}
	// The two formats do not mix: either Yarn would ignore the other's entries.
	for _, data := range []string{
		"__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  resolved: \"https://h/a.tgz\"\n",
		entry + "  resolution \"b@npm:1.0.0\"\n",
	} {
		if _, err := Parse("yarn.lock", FormatYarn, []byte(data)); err == nil {
			t.Errorf("%q was read", data)
		}
	}
}

func TestYarnEntryForSeveralNames(t *testing.T) {
	lf := auditParse(t, FormatYarn, "\"b@npm:a@^1\", \"a@^1\", \"c@https://h.example/x\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz\"\n")
	if len(lf.Packages) != 2 || lf.Packages[0].Name != "a" || lf.Packages[0].Source != "" || lf.Packages[1].Name != "c" || lf.Packages[1].Source == "" {
		t.Errorf("packages %+v", lf.Packages)
	}
}

func TestRepository(t *testing.T) {
	for u, want := range map[string]string{
		"https://github.com/Acme/Tool.git":                                        "https://github.com/acme/tool",
		"git@github.com:acme/tool.git":                                            "https://github.com/acme/tool",
		"https://api.github.com/repos/acme/tool/zipball/abc":                      "https://github.com/acme/tool",
		"https://codeload.github.com/acme/tool/legacy.zip/abc":                    "https://github.com/acme/tool",
		"https://api.github.com/repositories/42/zipball/abc":                      "https://api.github.com/repositories/42",
		"https://gitlab.com/acme/group/tool.git":                                  "https://gitlab.com/acme/group/tool",
		"https://gitlab.com/acme/group/tool/-/archive/abc/tool.zip":               "https://gitlab.com/acme/group/tool",
		"https://gitlab.com/api/v4/projects/acme%2Fgroup%2Ftool/repository/a.zip": "https://gitlab.com/acme/group/tool",
		"https://bitbucket.org/acme/tool/get/abc.zip":                             "https://bitbucket.org/acme/tool",
		"https://codeberg.org/api/v1/repos/acme/tool/archive/%prettyversion%.zip": "https://codeberg.org/acme/tool",
		"https://codeberg.org/api/v1/repos/acme/tool/archive/1.zip":               "https://codeberg.org/acme/tool",
		"https://repo.packagist.org/x/y.zip":                                      "",
		"https://git.example/acme/tool.git":                                       "",
		"":                                                                        "",
	} {
		if got := repository(u); got != want {
			t.Errorf("repository(%q) = %q, want %q", u, got, want)
		}
	}
}

func TestRegistryOwner(t *testing.T) {
	for u, want := range map[string]string{
		"https://npm.corp.example/a/b":                                "https://npm.corp.example",
		"https://gitlab.com/api/v4/projects/7/packages/pypi/simple":   "https://gitlab.com/projects/7",
		"https://pkgs.dev.azure.com/org/project/_packaging/feed/pypi": "https://pkgs.dev.azure.com/org",
		"https://dl.cloudsmith.io/public/org/repo/python/simple":      "https://dl.cloudsmith.io/org/repo",
		"https://europe-python.pkg.dev/project/repo/simple":           "https://europe-python.pkg.dev/project",
		"https://github.com/org/repo/releases/download/v1/a.whl":      "https://github.com/org",
		"https://s3.amazonaws.com/bucket/a.whl":                       "https://s3.amazonaws.com/bucket",
		"https://s3.amazonaws.com":                                    "https://s3.amazonaws.com/",
	} {
		if got := registryOwner(u); got != want {
			t.Errorf("registryOwner(%q) = %q, want %q", u, got, want)
		}
	}
}
