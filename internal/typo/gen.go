//go:build ignore

// gen refreshes the popular-package lists in data/. Run it with
//
//	go run ./internal/typo/gen.go
//
// from the repository root. The lists are ordered by popularity.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const ua = "depdelta-gen (+https://github.com/abdulbaset-ks/depdelta)"

func get(url string) []byte {
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", ua)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Fatalf("%s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatal(err)
	}
	return b
}

func write(name string, names []string, source string) {
	head := fmt.Sprintf("# %d most popular packages, from %s, fetched %s.\n# Regenerate with: go run ./internal/typo/gen.go\n",
		len(names), source, time.Now().UTC().Format("2006-01-02"))
	path := filepath.Join("internal", "typo", "data", name)
	if err := os.WriteFile(path, []byte(head+strings.Join(names, "\n")+"\n"), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s: %d names\n", path, len(names))
}

func main() {
	// npm: packages with high download counts or many dependents.
	src := "https://raw.githubusercontent.com/wooorm/npm-high-impact/main/lib/top.js"
	var npm []string
	for _, m := range regexp.MustCompile(`'([^']+)'`).FindAllSubmatch(get(src), -1) {
		npm = append(npm, string(m[1]))
	}
	write("npm.txt", npm, "wooorm/npm-high-impact")

	// PyPI: most downloaded projects over the last 30 days.
	var py struct {
		Rows []struct {
			Project string `json:"project"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(get("https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"), &py); err != nil {
		log.Fatal(err)
	}
	var pypi []string
	for _, r := range py.Rows {
		pypi = append(pypi, r.Project)
	}
	write("pypi.txt", pypi, "hugovk/top-pypi-packages")

	// crates.io: most downloaded crates (the API asks for one request a second).
	var crates []string
	for page := 1; page <= 100; page++ {
		var res struct {
			Crates []struct {
				Name string `json:"name"`
			} `json:"crates"`
		}
		if err := json.Unmarshal(get(fmt.Sprintf("https://crates.io/api/v1/crates?sort=downloads&per_page=100&page=%d", page)), &res); err != nil {
			log.Fatal(err)
		}
		for _, c := range res.Crates {
			crates = append(crates, c.Name)
		}
		time.Sleep(time.Second)
	}
	write("crates.txt", crates, "the crates.io API")
}
