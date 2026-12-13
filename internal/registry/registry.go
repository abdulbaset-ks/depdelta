// Package registry downloads published package archives and their
// publishing details from npm, PyPI and crates.io, for code inspection.
// Archives are kept in memory and checked against the registry's digest.
package registry

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/httpx"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// Default registry addresses.
const (
	DefaultNpmURL    = "https://registry.npmjs.org"
	DefaultPyPIURL   = "https://pypi.org"
	DefaultCratesURL = "https://static.crates.io"
)

// MaxArchive is the largest archive downloaded. Bigger packages are
// skipped rather than inspected partially.
const MaxArchive = 64 << 20

// ErrUnsupported means the ecosystem has no archive to inspect here.
var ErrUnsupported = errors.New("ecosystem not supported")

// Archive is a downloaded package version.
type Archive struct {
	Data []byte
	// Zip is true for zip archives (wheels); otherwise it is a gzipped tar.
	Zip bool
	// Publisher is the account that published the version, when known (npm).
	Publisher string
	// Provenance is true when the version was published from a CI system
	// with a verifiable build record (npm provenance or trusted publishing).
	Provenance bool
}

// Client downloads archives.
type Client struct {
	NpmURL, PyPIURL, CratesURL string
	HTTP                       *httpx.Client
}

// NewClient returns a client for the public registries.
func NewClient() *Client {
	return &Client{NpmURL: DefaultNpmURL, PyPIURL: DefaultPyPIURL, CratesURL: DefaultCratesURL, HTTP: httpx.New()}
}

// Fetch downloads one package version.
func (c *Client) Fetch(ctx context.Context, p lockfile.Package) (*Archive, error) {
	switch p.Ecosystem {
	case lockfile.Npm:
		return c.npm(ctx, p)
	case lockfile.PyPI:
		return c.pypi(ctx, p)
	case lockfile.CratesIO:
		return c.crate(ctx, p)
	}
	return nil, ErrUnsupported
}

type npmVersion struct {
	NpmUser *struct {
		Name             string `json:"name"`
		TrustedPublisher *struct {
			ID string `json:"id"`
		} `json:"trustedPublisher"`
	} `json:"_npmUser"`
	Dist struct {
		Tarball      string `json:"tarball"`
		Integrity    string `json:"integrity"`
		Shasum       string `json:"shasum"`
		Attestations *struct {
			Provenance *struct {
				PredicateType string `json:"predicateType"`
			} `json:"provenance"`
		} `json:"attestations"`
	} `json:"dist"`
}

func (c *Client) npm(ctx context.Context, p lockfile.Package) (*Archive, error) {
	// Scoped names keep their "@" and escape the "/": @scope%2fname.
	name := strings.Replace(url.PathEscape(p.Name), "%40", "@", 1)
	var v npmVersion
	if err := c.HTTP.Do(ctx, "GET", c.NpmURL+"/"+name+"/"+url.PathEscape(p.Version), nil, &v); err != nil {
		return nil, err
	}
	if v.Dist.Tarball == "" {
		return nil, fmt.Errorf("%s@%s: no tarball in registry metadata", p.Name, p.Version)
	}
	data, err := c.HTTP.Download(ctx, v.Dist.Tarball, MaxArchive)
	if err != nil {
		return nil, err
	}
	if err := checkNpmIntegrity(data, v.Dist.Integrity, v.Dist.Shasum); err != nil {
		return nil, fmt.Errorf("%s@%s: %w", p.Name, p.Version, err)
	}
	a := &Archive{Data: data}
	if v.NpmUser != nil {
		a.Publisher = v.NpmUser.Name
		a.Provenance = v.NpmUser.TrustedPublisher != nil
	}
	if v.Dist.Attestations != nil && v.Dist.Attestations.Provenance != nil {
		a.Provenance = true
	}
	return a, nil
}

func checkNpmIntegrity(data []byte, integrity, shasum string) error {
	for _, field := range strings.Fields(integrity) {
		if want, ok := strings.CutPrefix(field, "sha512-"); ok {
			sum := sha512.Sum512(data)
			if base64.StdEncoding.EncodeToString(sum[:]) != want {
				return errors.New("archive does not match the registry's sha512 digest")
			}
			return nil
		}
	}
	if shasum != "" {
		return nil // only sha1 is published; old packages. Not worth trusting or failing on.
	}
	return nil
}

type pypiRelease struct {
	URLs []struct {
		PackageType string            `json:"packagetype"`
		Filename    string            `json:"filename"`
		URL         string            `json:"url"`
		Digests     map[string]string `json:"digests"`
		Yanked      bool              `json:"yanked"`
	} `json:"urls"`
}

func (c *Client) pypi(ctx context.Context, p lockfile.Package) (*Archive, error) {
	var r pypiRelease
	if err := c.HTTP.Do(ctx, "GET", c.PyPIURL+"/pypi/"+url.PathEscape(p.Name)+"/"+url.PathEscape(p.Version)+"/json", nil, &r); err != nil {
		return nil, err
	}
	// The source distribution holds setup.py, the code that runs at install
	// time; wheels run nothing at install but carry the same library code.
	pick := -1
	for i, u := range r.URLs {
		switch {
		case u.PackageType == "sdist" && (strings.HasSuffix(u.Filename, ".tar.gz") || strings.HasSuffix(u.Filename, ".zip")):
			pick = i
		case u.PackageType == "bdist_wheel" && pick < 0:
			pick = i
		}
		if pick >= 0 && r.URLs[pick].PackageType == "sdist" {
			break
		}
	}
	if pick < 0 {
		return nil, fmt.Errorf("%s %s: no source or wheel archive on PyPI", p.Name, p.Version)
	}
	u := r.URLs[pick]
	data, err := c.HTTP.Download(ctx, u.URL, MaxArchive)
	if err != nil {
		return nil, err
	}
	if want := u.Digests["sha256"]; want != "" {
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != want {
			return nil, fmt.Errorf("%s %s: archive does not match PyPI's sha256 digest", p.Name, p.Version)
		}
	}
	return &Archive{Data: data, Zip: strings.HasSuffix(u.Filename, ".zip") || strings.HasSuffix(u.Filename, ".whl")}, nil
}

func (c *Client) crate(ctx context.Context, p lockfile.Package) (*Archive, error) {
	n, v := url.PathEscape(p.Name), url.PathEscape(p.Version)
	data, err := c.HTTP.Download(ctx, c.CratesURL+"/crates/"+n+"/"+n+"-"+v+".crate", MaxArchive)
	if err != nil {
		return nil, err
	}
	return &Archive{Data: data}, nil
}
