package lockfile

import (
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

func TestEcosystemFixtures(t *testing.T) {
	cases := []struct {
		file     string
		eco      Ecosystem
		want     []string
		warnings []string
	}{
		{
			file: "gemfile/new/Gemfile.lock", eco: RubyGems,
			want: []string{
				"actionpack@7.1.3", "actionview@7.1.3", "activesupport@7.1.3", "concurrent-ruby@1.2.3", "crass@1.0.6",
				"i18n@1.14.1", "internal-auth@4f1c2d9b7e8a6f5d3c2b1a0e9f8d7c6b5a4f3e2d", "loofah@2.22.0", "mini_portile2@2.8.5", "nokogiri@1.16.0", "racc@1.7.3", "rack@3.0.9",
				"rails-html-sanitizer@1.6.0", "sqlite3@1.7.0",
			},
		},
		{
			file: "gemfile/old/Gemfile.lock", eco: RubyGems,
			want: []string{"actionpack@7.0.8", "actionview@7.0.8", "activesupport@7.0.8", "concurrent-ruby@1.2.2", "i18n@1.14.1", "nokogiri@1.15.4", "racc@1.7.1", "rack@2.2.8"},
		},
		{
			file: "composer/new/composer.lock", eco: Packagist,
			want: []string{
				"acme/internal-tools@9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b", "acme/shared@path:../shared", "guzzlehttp/guzzle@7.8.1", "guzzlehttp/promises@2.0.2", "guzzlehttp/psr7@2.6.2", "laminas/laminas-diactoros@3.3.0",
				"mockery/mockery@1.6.7", "phpunit/phpunit@10.5.5", "symfony/console@v6.4.2", "twig/twig@v3.8.0",
			},
		},
		{
			file: "nuget/new/packages.lock.json", eco: NuGet,
			want: []string{
				"Microsoft.Extensions.Logging.Abstractions@8.0.0", "Newtonsoft.Json@13.0.3", "Serilog@3.1.1",
				"System.Text.Encodings.Web@6.0.0", "System.Text.Json@6.0.0", "System.Text.Json@8.0.4",
			},
		},
		{
			file: "nuget/old/packages.lock.json", eco: NuGet,
			want: []string{"Newtonsoft.Json@12.0.3", "System.Text.Encodings.Web@6.0.0", "System.Text.Json@6.0.0"},
		},
		{
			// The same tree as the other JavaScript lockfiles, plus an alias.
			file: "bun/new/bun.lock", eco: Npm,
			want: append(append([]string{}, jsTree...), "string-width@4.2.3", "local-config@path:../config", "tiny-utils@5e1f2a3"),
		},
		{
			file: "bun/old/bun.lock", eco: Npm,
			want: []string{"lodash@4.17.20"},
		},
		{
			file: "gradle/new/gradle.lockfile", eco: Maven,
			want: []string{
				"com.fasterxml.jackson.core:jackson-annotations@2.15.3", "com.fasterxml.jackson.core:jackson-core@2.15.3",
				"com.fasterxml.jackson.core:jackson-databind@2.15.3", "com.google.guava:failureaccess@1.0.2",
				"com.google.guava:guava@32.1.3-jre", "org.apache.logging.log4j:log4j-api@2.17.1",
				"org.apache.logging.log4j:log4j-core@2.17.1", "org.junit.jupiter:junit-jupiter-api@5.10.1", "org.slf4j:slf4j-api@2.0.9",
			},
		},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			lf := parseFixture(t, c.file)
			if lf.Ecosystem != c.eco {
				t.Errorf("ecosystem = %s, want %s", lf.Ecosystem, c.eco)
			}
			want := append([]string{}, c.want...)
			sort.Strings(want) // fixtures list one version per name
			if got := ids(lf); !reflect.DeepEqual(got, want) {
				t.Errorf("packages =\n%v\nwant\n%v", got, want)
			}
			if !reflect.DeepEqual(lf.Warnings, c.warnings) {
				t.Errorf("warnings = %q, want %q", lf.Warnings, c.warnings)
			}
			for _, p := range lf.Packages {
				if p.Ecosystem != c.eco {
					t.Errorf("%s has ecosystem %s", p.Name, p.Ecosystem)
				}
			}
		})
	}
}

func TestComposerDevAndLicense(t *testing.T) {
	lf := parseFixture(t, "composer/new/composer.lock")
	for _, c := range []struct {
		name, version, license string
		dev                    bool
	}{
		{"guzzlehttp/guzzle", "7.8.1", "MIT", false},
		{"twig/twig", "v3.8.0", "BSD-3-Clause", false},
		{"phpunit/phpunit", "10.5.5", "BSD-3-Clause", true},
		{"laminas/laminas-diactoros", "3.3.0", "BSD-3-Clause OR MIT", true},
	} {
		p := find(lf, c.name, c.version)
		if p == nil {
			t.Errorf("%s@%s missing", c.name, c.version)
			continue
		}
		if p.Dev != c.dev || p.License != c.license {
			t.Errorf("%s = dev %v, license %q; want dev %v, license %q", c.name, p.Dev, p.License, c.dev, c.license)
		}
	}
	// A package needed outside development stays so when also listed as dev.
	data := `{"packages":[{"name":"a/b","version":"1.0.0"}],"packages-dev":[{"name":"a/b","version":"1.0.0"},{"name":"c/d","version":"2.0.0"}]}`
	lf, err := Parse("composer.lock", FormatComposer, []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if p := find(lf, "a/b", "1.0.0"); p == nil || p.Dev {
		t.Errorf("a/b = %+v, want not dev", p)
	}
	if p := find(lf, "c/d", "2.0.0"); p == nil || !p.Dev {
		t.Errorf("c/d = %+v, want dev", p)
	}
}

func TestGemSpec(t *testing.T) {
	cases := map[string][2]string{
		"rack (3.0.9)":                          {"rack", "3.0.9"},
		"nokogiri (1.16.0-x86_64-linux)":        {"nokogiri", "1.16.0"},
		"nokogiri (1.16.0-java)":                {"nokogiri", "1.16.0"},
		"ffi (1.16.3-x64-mingw-ucrt)":           {"ffi", "1.16.3"},
		"rails (7.2.0.beta2)":                   {"rails", "7.2.0.beta2"},
		"google-protobuf (3.25.1-arm64-darwin)": {"google-protobuf", "3.25.1"},
		"rack":                                  {"", ""},
		"rack ()":                               {"", ""},
		"rack (-java)":                          {"", ""},
		"rack (1.0":                             {"", ""},
		" (1.0)":                                {"", ""},
	}
	for in, want := range cases {
		n, v, ok := parseGemSpec(in)
		if n != want[0] || v != want[1] || ok != (want[0] != "") {
			t.Errorf("parseGemSpec(%q) = %q, %q, %v; want %q, %q", in, n, v, ok, want[0], want[1])
		}
	}
}

func TestBunJSONC(t *testing.T) {
	data := `{
  // line comment with "quotes", and a comma,
  "lockfileVersion": 1, /* block
  comment */
  "packages": {
    "url-ish": ["url-ish@1.0.0", "", { "note": "a // not a comment, ]" },],
    "@scope/pkg": ["@scope/pkg@2.0.0-beta.1", "", {}, "sha512-x"],
  },
}`
	lf, err := Parse("bun.lock", FormatBun, []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"@scope/pkg@2.0.0-beta.1", "url-ish@1.0.0"}
	if got := ids(lf); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := string(stripJSONC([]byte(`{"a":"x\",}","b":[1,2,],}`))); got != `{"a":"x\",}","b":[1,2]}` {
		t.Errorf("stripJSONC = %s", got)
	}
}

func TestGradleOldStyle(t *testing.T) {
	// Gradle 6 wrote one file per configuration, without "=configurations".
	data := "# comment\r\norg.slf4j:slf4j-api:1.7.36\r\ncom.google.guava:guava:31.1-jre\r\n"
	lf, err := Parse("compileClasspath.lockfile", FormatGradle, []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"com.google.guava:guava@31.1-jre", "org.slf4j:slf4j-api@1.7.36"}
	if got := ids(lf); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestDetectEcosystems(t *testing.T) {
	cases := map[string]Format{
		"Gemfile.lock":                FormatGemfile,
		"api/gems.locked":             FormatGemfile,
		"Gemfile":                     "",
		"composer.lock":               FormatComposer,
		"composer.json":               "",
		"src/App/packages.lock.json":  FormatNuGet,
		"packages.config":             "",
		"bun.lock":                    FormatBun,
		"bun.lockb":                   "",
		"app/gradle.lockfile":         FormatGradle,
		"buildscript-gradle.lockfile": FormatGradle,
		`C:\repo\svc\gradle.lockfile`: FormatGradle,
		"gradle/libs.versions.toml":   "",
	}
	for path, want := range cases {
		got, ok := Detect(path)
		if got != want || ok != (want != "") {
			t.Errorf("Detect(%q) = %q, %v; want %q", path, got, ok, want)
		}
	}
	for f, eco := range map[Format]Ecosystem{
		FormatGemfile: RubyGems, FormatComposer: Packagist, FormatNuGet: NuGet, FormatBun: Npm, FormatGradle: Maven,
	} {
		if f.Ecosystem() != eco {
			t.Errorf("%s ecosystem = %s, want %s", f, f.Ecosystem(), eco)
		}
		if _, err := ParseFormat(string(f)); err != nil {
			t.Errorf("ParseFormat(%q): %v", f, err)
		}
	}
}

func TestEcosystemParseErrors(t *testing.T) {
	bad := []struct {
		format Format
		data   string
		msg    string
	}{
		{FormatGemfile, "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack 3.0.9\n", "line 4"},
		{FormatGemfile, "GEM\n  specs:\n    nokogiri (-x86_64-linux)\n", "line 3"},
		{FormatGemfile, "just some text\nnot a lockfile\n", "not a Gemfile.lock"},
		{FormatComposer, "{not json", "invalid composer.lock"},
		{FormatComposer, `{"packages":{"name":"a/b"}}`, "invalid composer.lock"},
		{FormatComposer, `{"packages":[{"name":"a/b","version":1}]}`, "invalid composer.lock"},
		{FormatNuGet, "[1,2]", "invalid packages.lock.json"},
		{FormatNuGet, `{"version":1,"dependencies":{"net8.0":["x"]}}`, "invalid packages.lock.json"},
		{FormatNuGet, `{}`, "not a NuGet"},
		{FormatBun, `{"lockfileVersion":1,"packages":{"a":"a@1.0.0"}}`, "invalid bun.lock"},
		{FormatBun, `{"lockfileVersion":1,"packages":{"a":[]}}`, "a package entry is not"},
		{FormatBun, `{"lockfileVersion":1,"packages":{"a":[{"x":1}]}}`, "a package entry is not"},
		{FormatBun, `{"lockfileVersion":1,"packages":{"a":["a"]}}`, "cannot read name and version"},
		{FormatBun, `{"packages":{}}`, "no lockfileVersion"},
		{FormatBun, "{\"lockfileVersion\": 1, /* unterminated", "invalid bun.lock"},
		{FormatGradle, "org.slf4j:slf4j-api=compileClasspath\n", "line 1"},
		{FormatGradle, "# header\nnot a coordinate\n", "line 2"},
		{FormatGradle, "a:b:c:d=x\n", "line 1"},
	}
	for _, c := range bad {
		_, err := Parse("x", c.format, []byte(c.data))
		if err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s %q: error %v, want one containing %q", c.format, c.data, err, c.msg)
		}
	}
}

func TestGemfilePrivateServer(t *testing.T) {
	data := []byte(`GEM
  remote: https://rubygems.org/
  specs:
    rack (3.0.9)

GEM
  remote: https://gems.example.com/private/
  specs:
    secret (1.0.0)
    other (2.0.0)

PLUGIN SOURCE
  remote: https://rubygems.org/
  specs:
    bundler-plugin (0.1.0)

DEPENDENCIES
  rack
`)
	lf, err := Parse("Gemfile.lock", FormatGemfile, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(lf.Packages) != 4 || lf.Packages[2].Name != "rack" || lf.Packages[0].Source != "https://rubygems.org/" || lf.Packages[0].Version != "0.1.0 (https://rubygems.org/)" ||
		!slices.Equal(lf.Packages[3].Registries, []string{"https://gems.example.com/private"}) {
		t.Errorf("packages: %+v", lf.Packages)
	}
	want := []string{"2 gems from sections that list gem servers other than rubygems.org; checked as rubygems.org gems, which may be wrong for private ones"}
	if strings.Join(lf.Warnings, "\n") != strings.Join(want, "\n") {
		t.Errorf("warnings: %q", lf.Warnings)
	}
}

func TestGemfileSeveralRemotes(t *testing.T) {
	// Bundler 1.x: one GEM section, several remotes, private one last.
	data := []byte("GEM\n  remote: https://rubygems.org/\n  remote: https://gems.example.com/\n  specs:\n    rails (7.0.0)\n    secret (1.0.0)\n\nDEPENDENCIES\n  rails\n")
	lf, err := Parse("Gemfile.lock", FormatGemfile, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(lf.Packages) != 2 || len(lf.Warnings) != 1 || !strings.Contains(lf.Warnings[0], "2 gems from sections that list gem servers other than rubygems.org") {
		t.Errorf("packages %+v, warnings %q", lf.Packages, lf.Warnings)
	}
}
