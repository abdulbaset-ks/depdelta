package inspect

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"slices"
	"strings"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// rawEntry is an entry of a tar archive, written as it is.
type rawEntry struct {
	name, prefix, link, body, magic string
	typ                             byte
	size                            int // when it differs from the length of body
	at475                           byte
}

func (e rawEntry) bytes() []byte {
	var h [512]byte
	copy(h[:100], e.name)
	copy(h[100:], "0000644\x000000000\x000000000\x00")
	size := len(e.body)
	if e.size != 0 {
		size = e.size
	}
	copy(h[124:], fmt.Sprintf("%011o\x0014000000000\x00        ", size))
	h[156] = '0'
	if e.typ != 0 {
		h[156] = e.typ
	}
	copy(h[157:257], e.link)
	if e.magic == "" {
		e.magic = "ustar\x0000"
	}
	copy(h[257:], e.magic)
	copy(h[345:500], e.prefix)
	if e.at475 != 0 {
		h[475] = e.at475
	}
	sum := 0
	for _, c := range h {
		sum += int(c)
	}
	copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
	return append(append(h[:], e.body...), make([]byte, -len(e.body)&511)...)
}

// record is one line of an extended header.
func record(k, v string) string {
	n := len(k) + len(v) + 3
	for {
		s := fmt.Sprintf("%d %s=%s\n", n, k, v)
		if len(s) == n {
			return s
		}
		n = len(s)
	}
}

func rawTar(entries ...rawEntry) []byte {
	var out []byte
	for _, e := range entries {
		out = append(out, e.bytes()...)
	}
	return append(out, make([]byte, 1024)...)
}

func gzipped(parts ...[]byte) []byte {
	var buf bytes.Buffer
	for _, p := range parts {
		w := gzip.NewWriter(&buf)
		w.Write(p)
		w.Close()
	}
	return buf.Bytes()
}

func zipped(t *testing.T, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, n := range names {
		f, err := w.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(f, "content of %q", n)
	}
	w.Close()
	return buf.Bytes()
}

// Archives that npm and pip do not unpack the way they look at first are
// not reported as clean: they are read as the package manager does, or
// reported as not fully inspected.
func TestUnusualTarArchives(t *testing.T) {
	const npm, pypi = lockfile.Npm, lockfile.PyPI
	pj := rawEntry{name: "package/package.json", body: "{}"}
	js := rawEntry{name: "package/a.js", body: "1"}
	hidden := rawEntry{name: "package/b.js", body: "2"}
	pax := func(typ byte, recs ...string) rawEntry {
		return rawEntry{name: "PaxHeader", typ: typ, body: strings.Join(recs, "")}
	}
	tests := []struct {
		name string
		eco  lockfile.Ecosystem
		data []byte
		want string // part of what is missed, or empty for a normal archive
	}{
		{"usual", npm, gzipped(rawTar(pj, js, hidden)), ""},
		{"usual, padded with zeros", npm, gzipped(append(rawTar(pj, js), make([]byte, 9<<10)...)), ""},
		{"usual long name", npm, gzipped(rawTar(pj, pax('x', record("path", "package/"+strings.Repeat("d/", 60)+"a.js")), js)), ""},
		{"usual long name of GNU tar", npm, gzipped(rawTar(pj, rawEntry{name: "././@LongLink", typ: 'L', body: "package/" + strings.Repeat("d/", 60) + "a.js\x00"}, js)), ""},
		{"usual global header", npm, gzipped(rawTar(pax('g', record("comment", "abc")), pj, js)), ""},
		{"usual two parts", npm, gzipped(rawTar(pj, rawEntry{name: "a.js", prefix: "package/sub", body: "1"})), ""},

		{"entries after the end", npm, gzipped(append(rawTar(pj, js), rawTar(hidden)...)), "data after its end"},
		{"second gzip member after the end", npm, gzipped(rawTar(pj, js), rawTar(hidden)), "data after its end"},
		{"folder with content", npm, gzipped(rawTar(pj, rawEntry{name: "package/d/", body: string(hidden.bytes())})), "a folder with content"},
		{"folder with a size", pypi, gzipped(rawTar(js, rawEntry{name: "package/d", typ: '5', size: 1024}, hidden)), "a link or folder with content"},
		{"link with content", npm, gzipped(rawTar(pj, rawEntry{name: "package/l", typ: '2', link: "x", body: string(hidden.bytes())})), "a link or folder with content"},
		{"file with a link", npm, gzipped(rawTar(pj, rawEntry{name: "package/a.js", link: "x", body: string(hidden.bytes())})), "a file that is also a link"},
		{"folder with a link", npm, gzipped(rawTar(pj, rawEntry{name: "package/d", typ: '5', link: "x"}, js)), "a file that is also a link"},
		{"link without a target", npm, gzipped(rawTar(pj, pax('x', record("path", "package/b.js")), rawEntry{name: "package/l", typ: '2'}, js)), "a link without a target"},
		{"two sizes", npm, gzipped(rawTar(pj, pax('x', record("size", "0")), rawEntry{name: "package/a.txt", body: string(hidden.bytes())})), "two sizes for one file"},
		{"old extended header", npm, gzipped(rawTar(pj, pax('X', record("path", "package/b.js")), rawEntry{name: "package/a.txt", body: "2"})), "an old kind of extended header"},
		{"old long name", pypi, gzipped(rawTar(js, rawEntry{name: "x", typ: 'N', body: "package/b.py\x00"}, rawEntry{name: "package/a.txt", body: "2"})), "an old kind of long file name"},
		{"unusual type", pypi, gzipped(rawTar(js, rawEntry{name: "package/b.py", typ: 'Z', body: "2"})), "an unusual type of file"},
		{"first part in another format", pypi, gzipped(rawTar(js, rawEntry{name: "a.py", prefix: "setup.py/..", magic: "ustar  \x00", body: "2"})), "a file name in two parts"},
		{"empty first part", npm, gzipped(rawTar(pj, rawEntry{name: "package/b.js", at475: 'x', body: "2"})), "a file name in two parts"},
		{"text after a name", npm, gzipped(rawTar(pj, rawEntry{name: "x", typ: 'L', body: "package/a.txt\x00\n/b.js"}, rawEntry{name: "package/a.txt", body: "2"})), "text hidden after a file name"},
		{"record in a record", npm, gzipped(rawTar(pj, pax('x', record("comment", "x\n"+record("path", "package/b.js"))), rawEntry{name: "package/a.txt", body: "2"})), "an extended header with several lines"},
		{"one name for all files", npm, gzipped(rawTar(pax('g', record("path", "package/b.js")), pj, js)), "for all files"},
		{"zip archive at the end", pypi, append(gzipped(rawTar(js)), zipped(t, "package/setup.py")...), "a zip archive at its end"},
		{"file in place of a link", pypi, gzipped(rawTar(js, rawEntry{name: "package/a.py", body: "1"}, rawEntry{name: "package/b.txt", typ: '2', link: "a.py"}, rawEntry{name: "package/b.txt", body: "2"})), "a file in place of a link"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ReadTar(bytes.NewReader(tt.data), tt.eco, DefaultLimits)
			missed := strings.Join(c.Missed, "\n")
			if tt.want == "" && missed != "" || !strings.Contains(missed, tt.want) {
				t.Errorf("missed %q, want %q; files %q", missed, tt.want, paths(c))
			}
		})
	}
}

// A size may not be negative: reading would go wrong.
func TestTarSizes(t *testing.T) {
	e := rawEntry{name: "package/a.js", body: "1"}.bytes()
	for i := range 12 {
		e[124+i] = 0xff
	}
	copy(e[148:], "        ")
	sum := 0
	for _, c := range e[:512] {
		sum += int(c)
	}
	copy(e[148:], fmt.Sprintf("%06o\x00 ", sum))
	if c := ReadTar(bytes.NewReader(gzipped(e)), lockfile.Npm, DefaultLimits); len(c.Missed) == 0 {
		t.Error("a negative size is accepted")
	}
}

// pip follows links in an sdist, so its files are inspected under the name of
// the link too.
func TestLinksInSdists(t *testing.T) {
	data := gzipped(rawTar(
		rawEntry{name: "p-1/data.txt", body: "import os"},
		rawEntry{name: "p-1/src/m.py", body: "x = 1"},
		rawEntry{name: "p-1/setup.py", typ: '2', link: "x.py"},
		rawEntry{name: "p-1/x.py", typ: '1', link: "p-1/src/m.py"},
		rawEntry{name: "p-1/lib", typ: '2', link: "src"},
		rawEntry{name: "p-1/away.py", typ: '2', link: "/etc/x"},
		rawEntry{name: "p-1/circle", typ: '2', link: "circle"},
	))
	c := ReadTar(bytes.NewReader(data), lockfile.PyPI, DefaultLimits)
	if len(c.Missed) > 0 {
		t.Errorf("missed %q", c.Missed)
	}
	for _, name := range []string{"setup.py", "x.py", "src/m.py", "lib/m.py"} {
		if i := slices.Index(paths(c), name); i < 0 || string(c.Files[i].Data) != "x = 1" {
			t.Errorf("%s is not inspected: %q", name, paths(c))
		}
	}

	data = gzipped(rawTar(rawEntry{name: "p-1/data.txt", body: "import os"}, rawEntry{name: "p-1/setup.py", typ: '2', link: "data.txt"}))
	c = ReadTar(bytes.NewReader(data), lockfile.PyPI, DefaultLimits)
	if len(c.Missed) == 0 {
		t.Errorf("a link to an unread file is not reported: %q", paths(c))
	}
	if c = ReadTar(bytes.NewReader(data), lockfile.Npm, DefaultLimits); len(c.Missed) > 0 {
		t.Errorf("npm leaves links out, but got %q", c.Missed)
	}
}

func TestUnusualZipArchives(t *testing.T) {
	plain := zipped(t, "p/a.txt")
	evil := zipped(t, "p/b.py")
	end := func(b []byte) int { return bytes.LastIndex(b, []byte("PK\x05\x06")) }

	// The end record of the first archive, as a comment of the second.
	comment := bytes.Clone(plain)
	comment = append(comment, plain[end(plain):]...)

	// A second directory, which the zip64 records point at.
	two := bytes.Clone(plain[:end(plain)])
	at := len(two)
	two = append(two, evil[:end(evil)]...)
	dir := at + bytes.Index(evil, []byte("PK\x01\x02"))
	rec := len(two)
	two = append(two, "PK\x06\x06"...)
	two = binary.LittleEndian.AppendUint64(two, 44)
	two = append(two, make([]byte, 12)...)
	for _, v := range []int{1, 1, rec - dir, dir} {
		two = binary.LittleEndian.AppendUint64(two, uint64(v))
	}
	two = append(two, "PK\x06\x07\x00\x00\x00\x00"...)
	two = binary.LittleEndian.AppendUint64(two, uint64(rec))
	two = append(two, 1, 0, 0, 0)
	two = append(two, plain[end(plain):]...)

	uni := func(name string) []byte {
		var buf bytes.Buffer
		w := zip.NewWriter(&buf)
		real := "p/b.py"
		extra := binary.LittleEndian.AppendUint16(nil, 0x7075)
		extra = binary.LittleEndian.AppendUint16(extra, uint16(5+len(real)))
		extra = append(extra, 1)
		extra = binary.LittleEndian.AppendUint32(extra, crc32.ChecksumIEEE([]byte(name)))
		h := &zip.FileHeader{Name: name, Extra: append(extra, real...)}
		if _, err := w.CreateRaw(h); err != nil {
			t.Fatal(err)
		}
		w.Close()
		return buf.Bytes()
	}

	// The same directory twice is fine.
	same := bytes.Clone(plain[:end(plain)])
	at, dir = len(same), bytes.Index(same, []byte("PK\x01\x02"))
	same = append(same, two[rec:rec+76]...)
	for i, v := range []int{1, 1, at - dir, dir} {
		binary.LittleEndian.PutUint64(same[at+24+8*i:], uint64(v))
	}
	binary.LittleEndian.PutUint64(same[at+64:], uint64(at))
	same = append(same, plain[end(plain):]...)

	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"usual", plain, ""},
		{"directory in two forms", same, ""},
		{"usual comment", func() []byte {
			b := append(bytes.Clone(plain), "hello"...)
			b[end(b)+20] = 5
			return b
		}(), ""},
		{"text before the archive", append([]byte("#!/usr/bin/env python3\n"), plain...), "data around its directory"},
		{"data after the end", append(bytes.Clone(plain), 0), "data after its end"},
		{"two end records", comment, "data around its directory"},
		{"two directories", two, "two directories"},
		{"name with a NUL", zipped(t, "p/b.py\x00.txt"), "a file with two names"},
		{"two names", uni("p/b.txt"), "a file with two names"},
		{"two names, one a folder", uni("p/b/"), "a file with two names"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ReadZip(bytes.NewReader(tt.data), int64(len(tt.data)), lockfile.PyPI, DefaultLimits)
			missed := strings.Join(c.Missed, "\n")
			if tt.want == "" && missed != "" || !strings.Contains(missed, tt.want) {
				t.Errorf("missed %q, want %q; files %q", missed, tt.want, paths(c))
			}
		})
	}
}

// A size that does not fit a signed number must not stop the inspection.
func TestZipSizes(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	h := &zip.FileHeader{Name: "p/a.py", UncompressedSize64: 1 << 63}
	if _, err := w.CreateRaw(h); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Create("p/b.py"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	c := ReadZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()), lockfile.PyPI, DefaultLimits)
	if len(c.Missed) != 1 || !strings.Contains(c.Missed[0], "a.py cannot be unpacked") || !slices.Contains(paths(c), "b.py") {
		t.Errorf("missed %q, files %q", c.Missed, paths(c))
	}
}

// Names take memory too.
func TestLongNames(t *testing.T) {
	lim := DefaultLimits
	lim.MaxNames = 1000
	name := "package/" + strings.Repeat("n", 90)
	var entries []rawEntry
	for range 20 {
		entries = append(entries, rawEntry{name: name})
	}
	if c := ReadTar(bytes.NewReader(gzipped(rawTar(entries...))), lockfile.Npm, lim); len(c.Missed) == 0 {
		t.Error("2,000 bytes of names pass a limit of 1,000")
	}
	if c := ReadTar(bytes.NewReader(gzipped(rawTar(entries[:5]...))), lockfile.Npm, lim); len(c.Missed) > 0 {
		t.Errorf("missed %q", c.Missed)
	}
}

// The first bytes of a program say what it is, also when the space for text
// is used up.
func TestProgramAfterMuchText(t *testing.T) {
	lim := Limits{MaxCode: 1000, MaxFile: 100, MaxTotalCode: 2500, MaxTotal: 50, MaxFiles: 10, MaxRead: 1 << 20}
	c := ReadTar(bytes.NewReader(gzipped(rawTar(
		rawEntry{name: "p/data.json", body: strings.Repeat("x", 45)},
		rawEntry{name: "p/run.json", body: "\x7fELF" + strings.Repeat("\x00", 600)},
	))), lockfile.Npm, lim)
	i := slices.Index(paths(c), "run.json")
	if i < 0 || !bytes.HasPrefix(c.Files[i].Data, []byte("\x7fELF")) {
		t.Errorf("the program is not recognised: %+v", c.Files)
	}
}
