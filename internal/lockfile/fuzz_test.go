package lockfile

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzParse checks that no parser panics, whatever the input.
func FuzzParse(f *testing.F) {
	seeds := []string{
		"npm/new/package-lock.json", "npm-v1/package-lock.json", "yarn-classic/new/yarn.lock",
		"yarn-berry/new/yarn.lock", "pnpm-v5/pnpm-lock.yaml", "pnpm-v9/new/pnpm-lock.yaml",
		"requirements/new/requirements.txt", "pipfile/new/Pipfile.lock", "poetry/new/poetry.lock",
		"uv/new/uv.lock", "gomod/new/go.mod", "cargo/new/Cargo.lock",
		"gemfile/new/Gemfile.lock", "composer/new/composer.lock", "nuget/new/packages.lock.json",
		"bun/new/bun.lock", "gradle/new/gradle.lockfile",
	}
	formats := Formats()
	for i, s := range seeds {
		data, err := os.ReadFile(filepath.Join("..", "..", "testdata", filepath.FromSlash(s)))
		if err != nil {
			f.Fatal(err)
		}
		if len(data) > 4096 {
			data = data[:4096]
		}
		f.Add(uint8(i), data)
	}
	f.Fuzz(func(t *testing.T, which uint8, data []byte) {
		format := Format(formats[int(which)%len(formats)])
		lf, err := Parse("x", format, data)
		if err == nil && lf == nil {
			t.Fatal("nil lockfile without error")
		}
	})
}
