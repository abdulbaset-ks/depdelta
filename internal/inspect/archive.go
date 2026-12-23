// Package inspect looks inside package archives for behavior that malicious
// packages rely on: install-time hooks, network access, reading secrets,
// running commands, hidden payloads. It never runs package code.
package inspect

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"strings"
	"sync"

	"github.com/abdulbaset-ks/depdelta/internal/inspect/inflate"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// File is one file from a package archive.
type File struct {
	// Path is relative to the package root, with forward slashes.
	Path string
	// Size is the file's full size. Data may hold less: see Limits.
	Size int64
	Data []byte
}

// Limits bound how much of an archive is read, so a hostile archive (a zip
// bomb, millions of files) cannot exhaust memory or time.
//
// Only the files the scanner looks at are kept in memory. Of the rest
// (native binaries, images, data), which make up most of a large package,
// only the start of an executable is kept.
type Limits struct {
	MaxCode      int64 // bytes kept of a file that can run, or of a manifest
	MaxFile      int64 // bytes kept of a file that is only searched for names
	MaxTotalCode int64 // bytes of code and manifests kept in total
	MaxTotal     int64 // bytes of other files, tests and documentation kept in total
	MaxFiles     int   // files in the archive
	MaxRead      int64 // bytes unpacked in total, kept or not
	MaxNames     int64 // bytes of file names in total
}

// DefaultLimits are generous for real packages: among about 1,800 popular
// and random npm and PyPI releases, the largest code file is 12 MB and the
// most code in one package 86 MB. The names in one take up to 4 MB.
var DefaultLimits = Limits{MaxCode: 16 << 20, MaxFile: 2 << 20, MaxTotalCode: 128 << 20, MaxTotal: 64 << 20,
	MaxFiles: 100_000, MaxRead: 2 << 30, MaxNames: 32 << 20}

// Contents is what was read of an archive.
type Contents struct {
	Files []File
	// Ecosystem is where the archive comes from.
	Ecosystem lockfile.Ecosystem
	// Missed says what could not be read, in plain words. When it is not
	// empty, a clean scan of Files does not mean a clean package.
	Missed []string
	// Known, when set, saves scanning a file again that another archive had.
	Known *Known

	buffers []*[]byte
}

// Release lets the memory of the files be used for other archives. Neither
// Files nor their data may be used after it. Findings stay valid.
func (c *Contents) Release() {
	c.Files = nil
	for _, b := range c.buffers {
		putBuffer(b)
	}
	c.buffers = nil
}

// Files are kept in buffers of 256 KB to 16 MB, which are used again.
// Small files share one.
const (
	smallBuffer = 256 << 10
	sharedMax   = smallBuffer // larger files get a buffer of their own
)

var bufferPools [7]sync.Pool

// getBuffer returns a buffer of at least n bytes.
func getBuffer(n int) *[]byte {
	for i := range bufferPools {
		if size := smallBuffer << i; n <= size {
			if b, ok := bufferPools[i].Get().(*[]byte); ok {
				return b
			}
			b := make([]byte, size)
			return &b
		}
	}
	b := make([]byte, n)
	return &b
}

func putBuffer(b *[]byte) {
	for i := range bufferPools {
		if len(*b) == smallBuffer<<i {
			bufferPools[i].Put(b)
		}
	}
}

// class is how much the scanner needs of a file.
type class int

const (
	classOther  class = iota // nothing but whether it is an executable
	classNames               // searched for module names
	classCode                // scanned, or read as a manifest
	classAuxile              // code in a test, documentation or example folder: scanned only when an install hook runs it
)

func classify(p string) class {
	switch {
	case langOf(p) != langNone:
		if isAuxiliary(p) {
			return classAuxile
		}
		return classCode
	case isGypFile(p), isManifest(p), path.Base(p) == "entry_points.txt":
		return classCode
	case npmSearched[strings.ToLower(path.Ext(p))]:
		return classNames
	}
	switch path.Base(p) {
	case "top_level.txt", "METADATA":
		return classNames
	}
	return classOther
}

// isManifest reports the files that declare a package's version,
// dependencies and install scripts.
func isManifest(p string) bool { return p == "package.json" || p == "PKG-INFO" || p == "Cargo.toml" }

// collector reads files into Contents within the limits.
type collector struct {
	out                *Contents
	lim                Limits
	code, other, files int64
	auxiliary          int64
	names, linked      int64
	head               [sniffLen]byte
	free               []byte          // rest of the buffer small files share
	oddities           map[string]bool // reported, by kind
}

// read returns the next n bytes of a file, which start with head. Its memory
// only grows as data arrives: the size of a file is a claim.
func (c *collector) read(head []byte, r io.Reader, n int) ([]byte, error) {
	if n <= sharedMax {
		if n > len(c.free) {
			// The first is small, as most packages are. The next are larger, so
			// that little is lost at their ends.
			size := smallBuffer
			if c.free != nil {
				size = 4 * smallBuffer
			}
			b := getBuffer(size)
			c.out.buffers = append(c.out.buffers, b)
			c.free = *b
		}
		data := c.free[:n:n]
		c.free = c.free[n:]
		_, err := io.ReadFull(r, data[copy(data, head):])
		return data, err
	}
	b := getBuffer(min(n, smallBuffer))
	have := copy(*b, head)
	for {
		m, err := io.ReadFull(r, (*b)[have:min(n, len(*b))])
		have += m
		if err != nil {
			putBuffer(b)
			return nil, err
		}
		if have == n {
			break
		}
		larger := getBuffer(min(n, 2*len(*b)))
		copy(*larger, (*b)[:have])
		putBuffer(b)
		b = larger
	}
	c.out.buffers = append(c.out.buffers, b)
	return (*b)[:n:n], nil
}

// errStop ends reading once a limit is hit; the reason is in Missed.
var errStop = errors.New("inspection limit reached")

func (c *collector) miss(format string, args ...any) {
	c.out.Missed = append(c.out.Missed, fmt.Sprintf(format, args...))
}

// maxName is the longest file name. Operating systems do not take longer
// ones, but an archive can hold names of a megabyte that take no space in it.
const maxName = 4096

func (c *collector) tooMany() error {
	c.miss("the archive holds more than %d files", c.lim.MaxFiles)
	return errStop
}

// add reads one file. Its path from the package root, as far as it is
// known, decides how much is kept.
func (c *collector) add(name string, size int64, r io.Reader) error {
	if c.files++; c.files > int64(c.lim.MaxFiles) {
		return c.tooMany()
	}
	if len(name) > maxName {
		c.odd("a very long file name", name)
		return nil
	}
	if c.names += int64(len(name)); c.lim.MaxNames > 0 && c.names > c.lim.MaxNames {
		c.miss("the file names in the archive take more than %s", megabytes(c.lim.MaxNames))
		return errStop
	}
	f := File{Path: name, Size: size}
	head := c.head[:min(size, sniffLen)]
	n, err := io.ReadFull(r, head)
	if err != nil {
		return err
	}
	head = head[:n]
	kind := classify(c.afterRoot(name))
	if kind == classOther && bytes.HasPrefix(head, []byte("#!")) {
		kind = classAuxile
	}
	// The start of an executable is kept when nothing else is.
	program := func() {
		if isExecutable(head) && isBinary(head) {
			f.Data = bytes.Clone(head)
		}
		// Of a script without an extension too, so that it is not taken for data
		// if it turns out to be a command.
		if langOf(name) == langNone && bytes.HasPrefix(head, []byte("#!")) {
			f.Data = bytes.Clone(head)
		}
	}
	limit, total, max := c.lim.MaxFile, &c.other, c.lim.MaxTotal
	switch kind {
	case classOther:
		program()
		c.out.Files = append(c.out.Files, f)
		return nil
	case classCode:
		limit, total, max = c.lim.MaxCode, &c.code, c.lim.MaxTotalCode
	case classAuxile:
		// Not from the room for data files: ordinary code may load these.
		limit, total = c.lim.MaxCode, &c.auxiliary
	}
	// A file that does not fit is kept without its data. The scanner
	// reports it if it is one it would have scanned.
	if keep := min(size, limit); *total+keep <= max {
		data, err := c.read(head[:min(int64(n), keep)], r, int(keep))
		if err != nil {
			return err
		}
		*total += keep
		f.Data = data
	} else {
		program()
	}
	c.out.Files = append(c.out.Files, f)
	return nil
}

// sniffLen is enough of a file to tell an executable from data.
const sniffLen = 512

// cappedReader fails once more than n bytes were read.
type cappedReader struct {
	r io.Reader
	n int64
}

var errUnpacked = errors.New("unpacks to too much data")

func (c *cappedReader) Read(b []byte) (int, error) {
	if c.n <= 0 {
		return 0, errUnpacked
	}
	n, err := c.r.Read(b[:min(int64(len(b)), c.n)])
	c.n -= int64(n)
	return n, err
}

// noData is an empty input.
type noData struct{}

func (noData) Read([]byte) (int, error) { return 0, io.EOF }

// Decompressors are used again: each has buffers of about 200 KB.
var (
	gzips    = sync.Pool{New: func() any { g, _ := inflate.NewGzip(noData{}); return g }}
	deflates = sync.Pool{New: func() any { return inflate.NewReader(noData{}) }}
)

// pooledInflater returns its decompressor to the pool when closed.
type pooledInflater struct{ *inflate.Reader }

func newInflater(r io.Reader) io.ReadCloser {
	z := deflates.Get().(*inflate.Reader)
	z.Reset(r)
	return &pooledInflater{z}
}

func (p *pooledInflater) Read(b []byte) (int, error) {
	if p.Reader == nil {
		return 0, errors.New("read after close")
	}
	return p.Reader.Read(b)
}

func (p *pooledInflater) Close() error {
	if p.Reader != nil {
		p.Reset(noData{})
		deflates.Put(p.Reader)
		p.Reader = nil
	}
	return nil
}

// ReadTar reads a .tgz, .tar.gz or .crate archive as it arrives, without
// holding it in memory. What cannot be read is listed in Contents.Missed.
func ReadTar(r io.Reader, eco lockfile.Ecosystem, lim Limits) *Contents {
	c := &collector{out: &Contents{Ecosystem: eco}, lim: lim}
	c.finish(c.tar(r))
	stripRoot(c.out)
	return c.out
}

// ReadZip reads a .zip or .whl archive.
func ReadZip(r io.ReaderAt, size int64, eco lockfile.Ecosystem, lim Limits) *Contents {
	c := &collector{out: &Contents{Ecosystem: eco}, lim: lim}
	c.finish(c.zip(r, size))
	stripRoot(c.out)
	return c.out
}

func (c *collector) zip(r io.ReaderAt, size int64) error {
	if err := c.zipEnd(r, size); err != nil {
		return err
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return fmt.Errorf("not a zip archive: %w", err)
	}
	zr.RegisterDecompressor(zip.Deflate, newInflater)
	unread, first := 0, ""
	left := c.lim.MaxRead
	for _, f := range zr.File {
		c.zipName(f)
		// Like pip, tell a folder by its name alone: file modes in a zip are
		// only a hint, and a script marked as a link or folder is still
		// unpacked as a file.
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		rc, err := f.Open()
		if err == nil && f.UncompressedSize64 > math.MaxInt64 {
			err = zip.ErrFormat
			rc.Close()
		}
		if err == nil {
			// The size in the zip directory may be wrong; the reader checks it
			// at the end of the file.
			lr := &cappedReader{rc, left}
			err = c.add(f.Name, int64(f.UncompressedSize64), lr)
			left = lr.n
			rc.Close()
		}
		if errors.Is(err, errStop) || errors.Is(err, errUnpacked) {
			return err
		}
		if err != nil { // encrypted, an unsupported compression method, or damaged
			if unread++; first == "" {
				first = f.Name
			}
		}
	}
	if unread > 0 {
		more := ""
		if unread > 1 {
			more = fmt.Sprintf(" and %d more", unread-1)
		}
		c.miss("%s%s cannot be unpacked (damaged, encrypted, or compressed in an unsupported way)", first, more)
	}
	return nil
}

// finish records why reading stopped early.
func (c *collector) finish(err error) {
	switch {
	case err == nil, errors.Is(err, errStop):
	case errors.Is(err, errUnpacked):
		c.miss("the archive unpacks to more than %s", megabytes(c.lim.MaxRead))
	default:
		c.miss("the archive cannot be read to the end: %v", err)
	}
}

func megabytes(n int64) string {
	if n < 1<<20 {
		return fmt.Sprintf("%d KB", (n+1023)>>10)
	}
	return fmt.Sprintf("%d MB", n>>20)
}

// clean makes a path relative, without "..", with forward slashes.
func clean(p string) string {
	return path.Clean("/" + strings.ReplaceAll(p, `\`, "/"))[1:]
}

// afterRoot guesses a file's path from the package root before the whole
// archive is known: below the first folder, or as it is when a manifest or
// a file at the top. Only the root manifests depend on it.
func (c *collector) afterRoot(name string) string {
	if c.out.Ecosystem == lockfile.Npm {
		return npmPath(name)
	}
	p := clean(name)
	if _, rest, ok := strings.Cut(p, "/"); ok {
		return rest
	}
	return p
}

// npmPath is where npm unpacks a file: it drops everything up to the first
// slash, whatever that is, so an extra top-level folder cannot move
// package.json out of sight, and "./x/y.js" ends up in x.
func npmPath(name string) string {
	if _, rest, ok := strings.Cut(name, "/"); ok && clean(rest) != "" {
		return clean(rest)
	}
	return clean(name)
}

// stripRoot cleans paths and removes the folder that holds the package.
// Archives other than npm's have one folder shared by every file
// ("name-1.0/" in sdists).
func stripRoot(c *Contents) {
	files := c.Files
	root := ""
	for i := range files {
		if c.Ecosystem == lockfile.Npm {
			files[i].Path = npmPath(files[i].Path)
			continue
		}
		p := clean(files[i].Path)
		files[i].Path = p
		top, _, nested := strings.Cut(p, "/")
		switch {
		case !nested:
			root = "\x00" // a file at the top: nothing to strip
		case root == "":
			root = top
		case root != top:
			root = "\x00"
		}
	}
	if root == "" || root == "\x00" {
		return
	}
	for i := range files {
		files[i].Path = strings.TrimPrefix(files[i].Path, root+"/")
	}
}
