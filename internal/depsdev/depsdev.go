// Package depsdev looks up package metadata (licenses, publish dates,
// deprecation) from the deps.dev API (https://docs.deps.dev/api/v3/).
package depsdev

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/httpx"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// DefaultURL is the public deps.dev API.
const DefaultURL = "https://api.deps.dev"

// Info is the metadata of one package version.
type Info struct {
	Licenses    []string
	PublishedAt time.Time
	Deprecated  bool
	// Failed is true when the lookup ended in an error, so nothing is known,
	// not even whether deps.dev has the version.
	Failed bool
}

// Client talks to deps.dev.
type Client struct {
	BaseURL     string
	HTTP        *httpx.Client
	Concurrency int
}

// NewClient returns a client for the given base URL.
func NewClient(baseURL string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), HTTP: httpx.New(), Concurrency: 8}
}

// systems maps the ecosystems deps.dev knows to its system names. It has no
// data for Packagist, so PHP packages are left out.
var systems = map[lockfile.Ecosystem]string{
	lockfile.Npm:      "npm",
	lockfile.PyPI:     "pypi",
	lockfile.Go:       "go",
	lockfile.CratesIO: "cargo",
	lockfile.RubyGems: "rubygems",
	lockfile.NuGet:    "nuget",
	lockfile.Maven:    "maven",
}

type versionResponse struct {
	PublishedAt  string   `json:"publishedAt"`
	Licenses     []string `json:"licenses"`
	IsDeprecated bool     `json:"isDeprecated"`
}

// Lookup fetches metadata for every package, keyed by Key(pkg). Packages
// deps.dev does not know are left out. Metadata is best effort: individual
// lookup failures are marked and counted in failed rather than returned as an
// error.
func (c *Client) Lookup(ctx context.Context, pkgs []lockfile.Package) (out map[string]Info, failed int) {
	out = make(map[string]Info, len(pkgs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(1, c.Concurrency))
	for _, p := range pkgs {
		system, ok := systems[p.Ecosystem]
		if !ok {
			continue
		}
		wg.Add(1)
		go func(p lockfile.Package) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			version := p.Version
			if p.Ecosystem == lockfile.Go && !strings.HasPrefix(version, "v") {
				version = "v" + version
			}
			u := c.BaseURL + "/v3/systems/" + system + "/packages/" + packagePath(p) + "/versions/" + url.PathEscape(version)
			var r versionResponse
			err := c.HTTP.Do(ctx, "GET", u, nil, &r)
			mu.Lock()
			defer mu.Unlock()
			if errors.Is(err, httpx.ErrNotFound) {
				return
			}
			if err != nil {
				failed++
				out[Key(p)] = Info{Failed: true}
				return
			}
			info := Info{Licenses: cleanLicenses(r.Licenses), Deprecated: r.IsDeprecated}
			if t, err := time.Parse(time.RFC3339, r.PublishedAt); err == nil {
				info.PublishedAt = t
			}
			out[Key(p)] = info
		}(p)
	}
	wg.Wait()
	return out, failed
}

// packagePath escapes a package name for the URL path. NuGet names are
// case-insensitive and deps.dev lists them in lower case; the colon in Maven's "group:artifact" must be
// escaped to stay part of one path segment.
func packagePath(p lockfile.Package) string {
	switch p.Ecosystem {
	case lockfile.NuGet:
		return url.PathEscape(strings.ToLower(p.Name))
	case lockfile.Maven:
		return strings.ReplaceAll(url.PathEscape(p.Name), ":", "%3A")
	}
	return url.PathEscape(p.Name)
}

// Key identifies a package version in Lookup results.
func Key(p lockfile.Package) string {
	return string(p.Ecosystem) + "|" + p.Name + "|" + p.Version
}

// cleanLicenses drops deps.dev's placeholder for an unknown license.
func cleanLicenses(in []string) []string {
	var out []string
	for _, l := range in {
		if l != "" && l != "non-standard" {
			out = append(out, l)
		}
	}
	return out
}
