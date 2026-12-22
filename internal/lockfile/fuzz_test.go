package lockfile

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// FuzzParse checks that no parser panics, whatever the input.
func FuzzParse(f *testing.F) {
	seeds := []string{
		"npm/new/package-lock.json", "npm-v1/package-lock.json", "yarn-classic/new/yarn.lock",
		"yarn-berry/new/yarn.lock", "pnpm-v5/pnpm-lock.yaml", "pnpm-v9/new/pnpm-lock.yaml",
		"requirements/new/requirements.txt", "pipfile/new/Pipfile.lock", "poetry/new/poetry.lock",
		"uv/new/uv.lock", "gomod/new/go.mod", "cargo/new/Cargo.lock",
		"gemfile/new/Gemfile.lock", "composer/old/composer.lock", "nuget/new/packages.lock.json",
		"bun/new/bun.lock", "gradle/new/gradle.lockfile",
		"sources/npm/package-lock.json", "sources/yarn-classic/yarn.lock", "sources/yarn-berry/yarn.lock",
		"sources/pnpm/pnpm-lock.yaml", "sources/requirements/requirements.txt", "sources/poetry/poetry.lock",
		"sources/uv/uv.lock", "sources/gemfile/Gemfile.lock", "sources/composer/composer.lock",
	}
	formats := Formats()
	f.Add(uint8(slices.Index(formats, string(FormatYarn))), []byte("\"0\":\n  resolved 0")) // no name
	for _, s := range seeds {
		// Feed each seed to its own parser: which indexes formats.
		format, ok := Detect(s)
		if !ok {
			f.Fatalf("%s: unknown format", s)
		}
		which := slices.Index(formats, string(format))
		data, err := os.ReadFile(filepath.Join("..", "..", "testdata", filepath.FromSlash(s)))
		if err != nil {
			f.Fatal(err)
		}
		if len(data) > 4096 {
			data = data[:4096]
		}
		f.Add(uint8(which), data)
	}
	f.Fuzz(func(t *testing.T, which uint8, data []byte) {
		format := Format(formats[int(which)%len(formats)])
		lf, err := Parse("x", format, data)
		if err == nil && lf == nil {
			t.Fatal("nil lockfile without error")
		}
		if err != nil {
			return
		}
		for _, p := range lf.Packages {
			if p.Name == "" || p.Version == "" || unsafeText(p.Source) {
				t.Fatalf("bad package %+v", p)
			}
		}
	})
}
