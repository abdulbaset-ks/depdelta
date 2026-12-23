package inspect

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/abdulbaset-ks/depdelta/internal/inspect/inflate"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// npm, pip and cargo each read tar archives in their own way, and archive/tar
// in another. They agree on what ordinary tools write, but an archive can be
// made so that they see different files in it, and then a scan of what one
// sees says nothing about what another installs. So depdelta reads the
// headers itself. It takes the plain format that all of them read alike, and
// reports everything else as not inspected: see tarReader.odd.

// tarHeader is one file, folder or link of an archive.
type tarHeader struct {
	name, link string
	typ        byte
	size       int64
}

// Types of tar entries, as in archive/tar.
const (
	tarFile        = '0'
	tarOldFile     = '\x00'
	tarContiguous  = '7'
	tarHardLink    = '1'
	tarSymlink     = '2'
	tarChar        = '3'
	tarBlockDevice = '4'
	tarDir         = '5'
	tarFifo        = '6'
	tarPax         = 'x'
	tarGlobal      = 'g'
	tarLongName    = 'L'
	tarLongLink    = 'K'
	tarOldPax      = 'X' // Solaris; pip and npm take it for tarPax
	tarOldLongName = 'N' // npm takes it for tarLongName
)

const tarBlockSize = 512

// maxTarMeta is the largest extended header read, as in archive/tar and npm.
const maxTarMeta = 1 << 20

var errTar = errors.New("invalid tar header")

// tarReader reads the entries of a tar archive.
type tarReader struct {
	in    *unpacked
	eco   lockfile.Ecosystem
	odd   func(why, name string) // called for what package managers do not agree on
	left  int64                  // rest of the current file
	pad   int64
	block [tarBlockSize]byte
}

// Read reads the current file.
func (t *tarReader) Read(b []byte) (int, error) {
	if t.left == 0 {
		return 0, io.EOF
	}
	n, err := t.in.Read(b[:min(int64(len(b)), t.left)])
	t.left -= int64(n)
	if err == io.EOF && t.left > 0 {
		err = io.ErrUnexpectedEOF
	}
	if t.left == 0 {
		err = nil
	}
	return n, err
}

// tarMeta is what the extended headers before an entry say about it.
type tarMeta struct {
	path, link, size *string
}

// next returns the next entry. The error is io.EOF at the end.
func (t *tarReader) next() (h tarHeader, err error) {
	if err := t.in.skip(t.left + t.pad); err != nil {
		return h, err
	}
	t.left, t.pad = 0, 0
	var meta tarMeta
	some := false // an extended header came before
	for {
		if _, err := io.ReadFull(t.in, t.block[:]); err != nil {
			if err == io.EOF && some {
				err = io.ErrUnexpectedEOF
			}
			return h, err
		}
		b := &t.block
		if *b == [tarBlockSize]byte{} {
			if some {
				return h, errTar
			}
			return h, t.end()
		}
		if !t.checksum() {
			return h, errTar
		}
		size, ok := tarNumber(b[124:136])
		if !ok {
			return h, errTar
		}
		name := t.text(b[:100])
		typ := b[156]
		switch typ {
		case tarPax, tarOldPax, tarGlobal:
			if typ == tarOldPax {
				t.odd("an old kind of extended header", name)
			}
			data, err := t.meta(size)
			if err != nil {
				return h, err
			}
			if typ != tarGlobal {
				some = true
			}
			if !t.pax(data, typ == tarGlobal, &meta) {
				return h, errTar
			}
			continue
		case tarLongName, tarLongLink, tarOldLongName:
			if typ == tarOldLongName {
				t.odd("an old kind of long file name", name)
			}
			data, err := t.meta(size)
			if err != nil {
				return h, err
			}
			some = true
			if typ == tarLongLink {
				t.set(&meta.link, t.text(data))
			} else {
				t.set(&meta.path, t.text(data))
			}
			continue
		}

		h = tarHeader{name: name, link: t.text(b[157:257]), typ: typ, size: size}
		if prefix := t.text(b[345:500]); prefix != "" {
			// Only this format has the rest of a long name here, but pip looks
			// at it in any format.
			posix := string(b[257:265]) == "ustar\x0000"
			if !posix && meta.path == nil {
				t.odd("a file name in two parts", name)
			}
			if posix {
				h.name = prefix + "/" + name
			}
		} else if t.eco == lockfile.Npm && b[475] != 0 && meta.path == nil {
			// npm takes this byte for the end of a long first part.
			t.odd("a file name in two parts", name)
		}
		if meta.path != nil {
			h.name = *meta.path
		}
		if meta.link != nil {
			h.link = *meta.link
		}
		if meta.size != nil {
			n, ok := tarDigits(*meta.size)
			if !ok {
				return h, errTar
			}
			if size != 0 && size != n {
				t.odd("two sizes for one file", h.name)
			}
			h.size = n
		}
		if h.name == "" {
			t.odd("a file without a name", h.name)
		}
		body := h.size // what follows, in the eyes of the package manager
		switch typ {
		case tarFile, tarOldFile, tarContiguous:
			// A name that ends in "/" makes it a folder, for some.
			// pip looks at the short name, which can be cut there, for the old type.
			if strings.HasSuffix(h.name, "/") || typ == tarOldFile && strings.HasSuffix(name, "/") {
				if h.size > 0 {
					t.odd("a folder with content", h.name)
					body = t.npmReads(0, body)
				} else {
					h.typ = tarDir
				}
			}
		case tarHardLink, tarSymlink, tarChar, tarBlockDevice, tarDir, tarFifo:
			if h.size > 0 {
				t.odd("a link or folder with content", h.name)
				// npm skips the content of a link; pip has none.
				if typ == tarDir {
					body = 0
				} else {
					body = t.npmReads(body, 0)
				}
			}
		default:
			// pip unpacks other types as files.
			t.odd("an unusual type of file", h.name)
		}
		if t.eco == lockfile.Npm {
			// npm skips such an entry, but not its content, and uses the
			// extended header before it for the next one.
			if link := typ == tarHardLink || typ == tarSymlink; !link && h.link != "" {
				t.odd("a file that is also a link", h.name)
				body = 0
			} else if link && h.link == "" {
				t.odd("a link without a target", h.name)
				body = 0
			}
		}
		t.left, t.pad = body, -body&(tarBlockSize-1)
		return h, nil
	}
}

// npmReads picks a size for npm, and another for the rest.
func (t *tarReader) npmReads(npm, others int64) int64 {
	if t.eco == lockfile.Npm {
		return npm
	}
	return others
}

// end checks that nothing follows the archive: some readers go on after its
// end, and pip prefers a zip archive that is there.
func (t *tarReader) end() error {
	var buf [32 << 10]byte
	for {
		n, err := t.in.Read(buf[:])
		if (err == gzip.ErrHeader || err == io.ErrUnexpectedEOF) && t.in.gz.OnlyZerosLeft() {
			err = io.EOF
		}
		if len(bytes.TrimLeft(buf[:n], "\x00")) > 0 || err == gzip.ErrHeader {
			t.odd("data after its end", "")
			return io.EOF
		}
		if err != nil {
			return err
		}
	}
}

// meta reads the content of an extended header.
func (t *tarReader) meta(size int64) ([]byte, error) {
	if size > maxTarMeta {
		return nil, errTar
	}
	data := make([]byte, size)
	_, err := io.ReadFull(t.in, data)
	if err == nil {
		err = t.in.skip(-size & (tarBlockSize - 1))
	}
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return data, err
}

// checksum verifies the header. Some old programs added signed bytes, which
// npm does not accept.
func (t *tarReader) checksum() bool {
	want, ok := tarNumber(t.block[148:156])
	sum, signed := int64(8*' '), int64(8*' ')
	for i, c := range t.block {
		if i < 148 || i >= 156 {
			sum += int64(c)
			signed += int64(int8(c))
		}
	}
	if t.eco == lockfile.Npm && t.block[155] >= '0' && t.block[155] <= '9' {
		return false // npm would read on into the next field
	}
	return ok && (want == sum || want == signed && t.eco != lockfile.Npm)
}

// text reads a name, which ends at the first NUL.
func (t *tarReader) text(b []byte) string {
	s, rest, _ := bytes.Cut(b, []byte{0})
	// npm drops what follows the NUL only up to the end of a line.
	if t.eco == lockfile.Npm && (bytes.ContainsAny(rest, "\r\n") || bytes.Contains(rest, []byte("\u2028")) || bytes.Contains(rest, []byte("\u2029"))) {
		t.odd("text hidden after a file name", string(s))
	}
	return string(s)
}

// set stores what an extended header says. Two that differ are not read
// alike.
func (t *tarReader) set(to **string, value string) {
	if value == "" || *to != nil && **to != value {
		t.odd("two names for one file", value)
	}
	*to = &value
}

// pax reads the records of an extended header, "length key=value\n". It
// reports false when they are not valid.
func (t *tarReader) pax(data []byte, global bool, meta *tarMeta) bool {
	for len(data) > 0 {
		digits, _, ok := bytes.Cut(data[:min(len(data), 20)], []byte(" "))
		n, valid := tarDigits(string(digits))
		if !ok || !valid || n > int64(len(data)) || n < int64(len(digits))+4 || data[n-1] != '\n' {
			return false
		}
		record := data[len(digits)+1 : n-1]
		data = data[n:]
		k, v, ok := strings.Cut(string(record), "=")
		if !ok || k == "" || strings.IndexByte(k, 0) >= 0 {
			return false
		}
		named := k == "path" || k == "linkpath" || k == "size"
		switch {
		case strings.HasPrefix(k, "GNU.sparse."):
			t.odd("a sparse file", v)
		case strings.IndexByte(v, '\n') >= 0 && (named || t.eco == lockfile.Npm && hiddenRecord(v)):
			t.odd("an extended header with several lines", v) // npm reads them line by line
		case named && global:
			t.odd("one name or size for all files", v)
		case named && strings.IndexByte(v, 0) >= 0:
			return false
		}
		if global {
			continue
		}
		switch k {
		case "path":
			t.set(&meta.path, v)
		case "linkpath":
			t.set(&meta.link, v)
		case "size":
			t.set(&meta.size, v)
		}
	}
	return true
}

// hiddenRecord reports a line in the value of a record, after the first, that
// is a record too when each line is read on its own.
func hiddenRecord(v string) bool {
	_, rest, more := strings.Cut(v, "\n")
	for more {
		var line string
		line, rest, more = strings.Cut(rest, "\n")
		digits, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		if n, ok := tarDigits(digits); ok && n == int64(len(line))+1 {
			return true
		}
	}
	return false
}

// tarNumber reads a number field: octal digits between spaces and NULs, or,
// for large ones, a binary number.
func tarNumber(b []byte) (int64, bool) {
	if b[0] == 0x80 {
		for _, c := range b[:len(b)-8] {
			if c != 0 && c != 0x80 {
				return 0, false
			}
		}
		n := binary.BigEndian.Uint64(b[len(b)-8:])
		if len(b) == 8 {
			n &^= 0x80 << 56
		}
		return int64(n), n < 1<<62
	}
	b = bytes.TrimLeft(b, " ")
	b = bytes.TrimRight(b, " \x00")
	n := int64(0)
	for _, c := range b {
		if c < '0' || c > '7' {
			return 0, false
		}
		n = n<<3 | int64(c-'0')
	}
	return n, true
}

// tarDigits reads a decimal number.
func tarDigits(s string) (int64, bool) {
	if s == "" || len(s) > 18 {
		return 0, false
	}
	n := int64(0)
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	return n, true
}

// unpacked reads gzip data up to a limit.
type unpacked struct {
	gz   *inflate.Gzip
	left int64
}

func (u *unpacked) Read(b []byte) (int, error) {
	if u.left <= 0 {
		return 0, errUnpacked
	}
	n, err := u.gz.Read(b[:min(int64(len(b)), u.left)])
	u.left -= int64(n)
	return n, err
}

// skip goes n bytes forward.
func (u *unpacked) skip(n int64) error {
	m := u.gz.Discard(min(n, u.left))
	u.left -= m
	if m == n {
		return nil
	}
	_, err := u.Read(make([]byte, 1))
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

func (c *collector) tar(r io.Reader) error {
	var tail *tailReader
	if c.out.Ecosystem == lockfile.PyPI {
		tail = &tailReader{r: r}
		r = tail
	}
	gz := gzips.Get().(*inflate.Gzip)
	defer func() {
		_ = gz.Reset(noData{}) // the pool must not hold on to r
		gzips.Put(gz)
	}()
	if err := gz.Reset(r); err != nil {
		return fmt.Errorf("not a gzip archive: %w", err)
	}
	t := &tarReader{in: &unpacked{gz, c.lim.MaxRead}, eco: c.out.Ecosystem, odd: c.odd}
	var links []tarHeader
	for {
		h, err := t.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading tar: %w", err)
		}
		switch h.typ {
		case tarDir, tarChar, tarBlockDevice, tarFifo:
			continue
		case tarHardLink, tarSymlink:
			if c.out.Ecosystem != lockfile.Npm { // npm leaves links out
				links = append(links, h)
				if len(links) > c.lim.MaxFiles {
					return c.tooMany()
				}
			}
			continue
		}
		if err := c.add(h.name, h.size, t); err != nil {
			return err
		}
	}
	if tail != nil && tail.zip() {
		c.odd("a zip archive at its end", "")
	}
	return c.links(links)
}

// odd records a way in which the archive is not made as usual, so that
// package managers may unpack other files than were inspected. One of each
// kind is enough.
func (c *collector) odd(why, name string) {
	if c.oddities[why] {
		return
	}
	if c.oddities == nil {
		c.oddities = map[string]bool{}
	}
	c.oddities[why] = true
	if name != "" {
		why += fmt.Sprintf(" (%.100s)", name)
	}
	c.miss("package managers may unpack other files than were inspected: the archive has %s", why)
}

// tailReader remembers the end of what it reads.
type tailReader struct {
	r   io.Reader
	buf []byte
	n   int64 // bytes read
}

// zipTail is how far from the end of a file the end record of a zip archive
// can start: 22 bytes and a comment.
const zipTail = 22 + 1<<16 - 1

func (t *tailReader) Read(b []byte) (int, error) {
	n, err := t.r.Read(b)
	t.n += int64(n)
	if len(t.buf)+n > 4*zipTail {
		keep := max(0, zipTail-n)
		t.buf = t.buf[:copy(t.buf, t.buf[max(0, len(t.buf)-keep):])]
	}
	t.buf = append(t.buf, b[max(0, n-zipTail):n]...)
	return n, err
}

// zip reports whether Python takes the file for a zip archive, which pip then
// unpacks as one, whatever its name. Nothing else has to be wrong with it: a
// zip file stored in the archive is enough when it comes last.
func (t *tailReader) zip() bool {
	b := t.buf[max(0, len(t.buf)-zipTail):]
	at := bytes.LastIndex(b, []byte("PK\x05\x06"))
	if at < 0 || at+22 > len(b) {
		return false
	}
	end := b[at:]
	files, size := binary.LittleEndian.Uint16(end[10:]), int64(binary.LittleEndian.Uint32(end[12:]))
	dir := int64(at) - size // where its directory starts, in b
	if dir >= 0 {
		return files > 0 && bytes.HasPrefix(b[dir:], []byte("PK\x01\x02"))
	}
	return files > 0 && (size == 1<<32-1 || t.n-int64(len(b))+dir >= 0)
}

// links adds the files that links stand for, under the name of the link. pip
// follows them: a setup.py may be a link to any other file.
func (c *collector) links(links []tarHeader) error {
	if len(links) == 0 {
		return nil
	}
	to := map[string]string{}
	var names []string
	for _, l := range links {
		target := clean(l.link)
		if l.typ == tarSymlink {
			if strings.HasPrefix(l.link, "/") {
				continue // outside the archive
			}
			target = path.Join(path.Dir(clean(l.name)), strings.ReplaceAll(l.link, `\`, "/"))
			if target == ".." || strings.HasPrefix(target, "../") {
				continue
			}
		}
		name := clean(l.name)
		if _, ok := to[name]; !ok {
			names = append(names, name)
		}
		to[name] = target
	}
	// follow replaces links in p, also where only a folder in it is one.
	follow := func(p string) string {
		for range 20 {
			next := ""
			c.linked += int64(len(p) * (strings.Count(p, "/") + 1))
			for i := 0; i <= len(p) && next == ""; i++ {
				if i < len(p) && p[i] != '/' {
					continue
				}
				if t, ok := to[p[:i]]; ok {
					next = path.Join(t, strings.TrimPrefix(p[i:], "/"))
				}
			}
			if next == "" {
				return p
			}
			p = next
		}
		return "" // a circle
	}
	files := c.out.Files
	byPath := make(map[string]int, len(files))
	for i, f := range files {
		p := clean(f.Path)
		byPath[p] = i
		if follow(p) != p {
			c.odd("a file in place of a link", f.Path)
		}
		if c.linked > maxLinked {
			return c.tooManyLinks()
		}
	}
	add := func(name string, f File) error {
		kind := classify(c.afterRoot(name))
		if kind == classOther {
			return nil
		}
		if c.files++; c.files > int64(c.lim.MaxFiles) {
			return c.tooMany()
		}
		if kind == classCode && f.Data == nil && f.Size > 0 {
			c.miss("%s is a link to %s, which was not read", name, f.Path)
			return nil
		}
		f.Path = name
		c.out.Files = append(c.out.Files, f)
		return nil
	}
	for _, name := range names {
		target := follow(name)
		if c.linked > maxLinked {
			return c.tooManyLinks()
		}
		if target == "" {
			continue
		}
		if i, ok := byPath[target]; ok {
			if err := add(name, files[i]); err != nil {
				return err
			}
			continue
		}
		// A link to a folder. Going through all files for each link has a
		// limit too.
		if c.linked += int64(len(files)); c.linked > maxLinked {
			return c.tooManyLinks()
		}
		for _, f := range files {
			if rest, ok := strings.CutPrefix(clean(f.Path), target+"/"); ok || target == "." || target == "" {
				if !ok {
					rest = clean(f.Path)
				}
				if err := add(name+"/"+rest, f); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// maxLinked bounds the work to resolve links: files looked at, and bytes of
// names searched for links.
const maxLinked = 256 << 20

func (c *collector) tooManyLinks() error {
	c.miss("the archive has too many links")
	return errStop
}
