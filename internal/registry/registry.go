// Package registry downloads published package archives and their
// publishing details from npm, PyPI and crates.io, for code inspection.
// Archives are read as they arrive and checked against the registry's digest,
// except for large wheels, of which only parts are downloaded (see Ranged).
package registry

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/httpx"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// Default registry addresses.
const (
	DefaultNpmURL    = "https://registry.npmjs.org"
	DefaultPyPIURL   = "https://pypi.org"
	DefaultCratesURL = "https://static.crates.io"
)

// MaxArchive is the largest archive downloaded. Packages that ship a program
// for one platform are often over 100 MB.
const MaxArchive = 256 << 20

// maxWheels is how many wheels of a PyPI release are read in any case. A
// release has one for every platform and Python version, up to a hundred,
// that should hold the same Python code next to different binaries.
const maxWheels = 4

// moreWheels is the time after which no further wheel of a release is read.
const moreWheels = 2 * time.Minute

// ErrUnsupported means the ecosystem has no archive to inspect here.
var ErrUnsupported = errors.New("ecosystem not supported")

// ErrDigest means a download is not the file the registry describes.
var ErrDigest = errors.New("does not match the registry's digest")

// ErrMissing means the registry lists an archive but does not have it.
var ErrMissing = errors.New("is listed by the registry, which does not have it")

// ErrFormat means an archive of a kind depdelta cannot read.
var ErrFormat = errors.New("is in an unsupported archive format")

// ErrTwice means the registry lists two files with one name.
var ErrTwice = errors.New("is listed twice by the registry")

// Archive is one archive of a package version.
type Archive struct {
	Name string
	// Zip is true for zip archives (wheels); otherwise it is a gzipped tar.
	Zip bool
	// Platform groups the archives of a release that serve the same purpose:
	// Source, or for a wheel the system it is for ("any", "linux", ...). It
	// says which archive of another release to compare with.
	Platform string
	// Err says why the archive could not be downloaded or verified.
	// Anything read from it must then be thrown away.
	Err error

	url    string
	sha256 string // hex
	sha512 string // base64
	size   int64  // when the registry says so (PyPI)
	more   bool   // a wheel beyond maxWheels
}

// Source is the Platform of a source distribution, and of the one archive
// that npm and crates.io have.
const Source = "source"

// Release describes a package version and its archives.
type Release struct {
	// Archives are the ones inspected.
	Archives []Archive
	// Wheels is how many wheels a PyPI release has, and WheelsRead how many
	// of them are in Archives.
	Wheels, WheelsRead int
	// Publisher is the account that published the version, when known (npm).
	Publisher string
	// Provenance is true when the version was published from a CI system
	// with a verifiable build record (npm provenance or trusted publishing).
	Provenance bool
	// Listed is true when the registry answered that it has the version.
	Listed bool
	// PublishedAt is when the newest file of the version was uploaded, when
	// the registry says so (PyPI).
	PublishedAt time.Time
}

// Client downloads archives.
type Client struct {
	NpmURL, PyPIURL, CratesURL string
	HTTP                       *httpx.Client
	// MoreWheels, when set, replaces moreWheels.
	MoreWheels time.Duration
}

// NewClient returns a client for the public registries.
func NewClient() *Client {
	return &Client{NpmURL: DefaultNpmURL, PyPIURL: DefaultPyPIURL, CratesURL: DefaultCratesURL, HTTP: httpx.New()}
}

// Fetch looks up one package version and downloads its archives, one after
// the other. Each function in read gets an archive's content while it
// arrives. What it finds may only be used once Fetch returns and the
// archive's Err is nil: the digest is known at the end of the download. Fetch
// itself fails when there is nothing to download, with httpx.ErrNotFound only
// when the registry does not know the version. ctx must carry a deadline.
//
// Of a large wheel only the parts that are asked for are downloaded: then the
// function gets a Ranged, and is called again with the whole archive if that
// does not work out.
func (c *Client) Fetch(ctx context.Context, p lockfile.Package, read ...func(Archive, io.Reader)) (*Release, error) {
	r, err := c.Describe(ctx, p)
	if err != nil {
		return nil, err
	}
	start, limit := time.Now(), moreWheels
	if c.MoreWheels != 0 {
		limit = c.MoreWheels
	}
	for i := range r.Archives {
		if r.Archives[i].more && time.Since(start) > limit {
			r.WheelsRead -= len(r.Archives) - i
			r.Archives = r.Archives[:i]
			break
		}
		if a := &r.Archives[i]; a.Err == nil {
			a.Err = c.download(ctx, *a, read)
			if errors.Is(a.Err, httpx.ErrNotFound) {
				if p.Ecosystem == lockfile.CratesIO {
					return nil, a.Err // the only request there is
				}
				a.Err = ErrMissing
			}
			// crates.io is only asked for the archive.
			r.Listed = r.Listed || a.Err == nil || errors.Is(a.Err, httpx.ErrTooLarge)
		}
	}
	return r, nil
}

// Describe looks up one package version without downloading its archives.
func (c *Client) Describe(ctx context.Context, p lockfile.Package) (*Release, error) {
	switch p.Ecosystem {
	case lockfile.Npm:
		return c.npm(ctx, p)
	case lockfile.PyPI:
		return c.pypi(ctx, p)
	case lockfile.CratesIO:
		return c.crate(p), nil
	}
	return nil, ErrUnsupported
}

// download streams an archive through its digest to the functions in read.
func (c *Client) download(ctx context.Context, a Archive, read []func(Archive, io.Reader)) error {
	if len(read) > 0 && a.Zip && a.Platform != Source && a.size >= minRanged && a.size <= MaxArchive && c.readRanged(ctx, a, read) {
		return nil
	}
	return c.HTTP.Stream(ctx, a.url, MaxArchive, func(body io.Reader) error {
		// Only the digests there is something to compare with are worth
		// computing: hashing is a large part of the work on a big archive.
		var h256, h512 hash.Hash
		if a.sha256 != "" {
			h256 = sha256.New()
			body = io.TeeReader(body, h256)
		}
		if a.sha512 != "" {
			h512 = sha512.New()
			body = io.TeeReader(body, h512)
		}
		for _, fn := range read {
			fn(a, body)
		}
		// The digest covers the whole file, also what follows the archive.
		if _, err := io.Copy(io.Discard, body); err != nil {
			return err
		}
		if h256 != nil && hex.EncodeToString(h256.Sum(nil)) != a.sha256 ||
			h512 != nil && base64.StdEncoding.EncodeToString(h512.Sum(nil)) != a.sha512 {
			return ErrDigest
		}
		return nil
	})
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

func (c *Client) npm(ctx context.Context, p lockfile.Package) (*Release, error) {
	// Scoped names keep their "@" and escape the "/": @scope%2fname.
	name := strings.Replace(url.PathEscape(p.Name), "%40", "@", 1)
	var v npmVersion
	if err := c.HTTP.Do(ctx, "GET", c.NpmURL+"/"+name+"/"+url.PathEscape(p.Version), nil, &v); err != nil {
		return nil, err
	}
	if v.Dist.Tarball == "" {
		return nil, fmt.Errorf("%s@%s: no tarball in registry metadata", p.Name, p.Version)
	}
	a := &Release{Listed: true, Archives: []Archive{{Name: p.Name + "-" + p.Version + ".tgz", Platform: Source, url: v.Dist.Tarball, sha512: npmSHA512(v.Dist.Integrity)}}}
	if v.NpmUser != nil {
		a.Publisher = v.NpmUser.Name
		a.Provenance = v.NpmUser.TrustedPublisher != nil
	}
	if v.Dist.Attestations != nil && v.Dist.Attestations.Provenance != nil {
		a.Provenance = true
	}
	return a, nil
}

// npmSHA512 is the sha512 digest in an npm integrity field. Old packages
// only have a sha1, which is not worth trusting or failing on.
func npmSHA512(integrity string) string {
	for _, field := range strings.Fields(integrity) {
		if want, ok := strings.CutPrefix(field, "sha512-"); ok {
			return want
		}
	}
	return ""
}

type pypiFile struct {
	PackageType string            `json:"packagetype"`
	Filename    string            `json:"filename"`
	URL         string            `json:"url"`
	Digests     map[string]string `json:"digests"`
	Size        int64             `json:"size"`
	Uploaded    string            `json:"upload_time_iso_8601"`
}

func (f pypiFile) archive() Archive {
	a := Archive{Name: f.Filename, Platform: Source, url: f.URL, sha256: f.Digests["sha256"], size: f.Size}
	switch {
	case strings.HasSuffix(f.Filename, ".whl"):
		a.Zip, a.Platform = true, parseWheel(f.Filename).system
	case strings.HasSuffix(f.Filename, ".zip"):
		a.Zip = true
	case strings.HasSuffix(f.Filename, ".tar.gz"), strings.HasSuffix(f.Filename, ".tgz"):
	default:
		a.Err = ErrFormat
	}
	return a
}

// pypi lists the source distribution, which holds setup.py, the code that
// runs at install time, and the wheels, which pip prefers and which need not
// hold the same code.
func (c *Client) pypi(ctx context.Context, p lockfile.Package) (*Release, error) {
	var meta struct {
		URLs []pypiFile `json:"urls"`
	}
	if err := c.HTTP.Do(ctx, "GET", c.PyPIURL+"/pypi/"+url.PathEscape(p.Name)+"/"+url.PathEscape(p.Version)+"/json", nil, &meta); err != nil {
		return nil, err
	}
	r := &Release{Listed: true}
	var wheels []pypiFile
	for _, f := range meta.URLs {
		if t, err := time.Parse(time.RFC3339, f.Uploaded); err == nil && t.After(r.PublishedAt) {
			r.PublishedAt = t
		}
		switch f.PackageType {
		case "sdist":
			r.Archives = append(r.Archives, f.archive())
		case "bdist_wheel":
			wheels = append(wheels, f)
		}
	}
	r.Wheels = len(wheels)
	r.WheelsRead = len(wheels)
	picked := pickWheels(wheels)
	first := map[string]int{}
	for _, f := range picked {
		first[f.Filename]++
		r.Archives = append(r.Archives, f.archive())
	}
	for _, f := range wheels {
		if first[f.Filename] > 0 {
			first[f.Filename]--
			continue
		}
		a := f.archive()
		a.more = true
		r.Archives = append(r.Archives, a)
	}
	names := map[string]bool{}
	for i := range r.Archives {
		a := &r.Archives[i]
		if names[a.Name] {
			a.Err = ErrTwice
		}
		names[a.Name] = true
	}
	if len(r.Archives) == 0 {
		return nil, errors.New("no source or wheel archive on PyPI")
	}
	return r, nil
}

func (c *Client) crate(p lockfile.Package) *Release {
	n, v := url.PathEscape(p.Name), url.PathEscape(p.Version)
	return &Release{Archives: []Archive{{Name: p.Name + "-" + p.Version + ".crate", Platform: Source,
		url: c.CratesURL + "/crates/" + n + "/" + n + "-" + v + ".crate"}}}
}
