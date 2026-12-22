package inflate

import (
	"compress/gzip"
	"encoding/binary"
	"hash/crc32"
	"io"
)

// Gzip decompresses gzip data: one or more members, each with a checksum.
type Gzip struct {
	z    *Reader
	sum  uint32 // CRC-32 and size of the member so far
	size uint32
	err  error
	zero bool // the bytes where the header of the last member failed are zero
}

// NewGzip returns a reader for the gzip data in r. It fails when r does not
// start with a gzip header.
func NewGzip(r io.Reader) (*Gzip, error) {
	g := &Gzip{z: NewReader(nil)}
	return g, g.Reset(r)
}

// Reset starts over with the data in r, keeping the buffers.
func (g *Gzip) Reset(r io.Reader) error {
	g.z.Reset(r)
	g.err = g.header()
	return g.err
}

func (g *Gzip) Read(p []byte) (int, error) {
	b, err := g.next(len(p))
	return copy(p, b), err
}

// Discard skips up to n bytes. They still count for the checksum. An error
// that stops it early is returned by the next call.
func (g *Gzip) Discard(n int64) (skipped int64) {
	for skipped < n && g.err == nil {
		b, _ := g.next(int(min(n-skipped, outSize)))
		skipped += int64(len(b))
	}
	return skipped
}

func (g *Gzip) next(max int) (b []byte, err error) {
	if g.err != nil {
		return nil, g.err
	}
	for len(b) == 0 {
		b, g.err = g.z.next(max)
		g.sum = crc32.Update(g.sum, crc32.IEEETable, b)
		g.size += uint32(len(b))
		if g.err != io.EOF {
			return b, g.err
		}
		var end [8]byte
		if _, err := io.ReadFull(g.z.in, end[:]); err != nil {
			g.err = unexpected(err)
			return b, g.err
		}
		if binary.LittleEndian.Uint32(end[:]) != g.sum || binary.LittleEndian.Uint32(end[4:]) != g.size {
			g.err = gzip.ErrChecksum
			return b, g.err
		}
		if g.err = g.header(); g.err != nil {
			return b, g.err
		}
	}
	return b, nil
}

// OnlyZerosLeft reports, after an error, that it is due to zeros where another
// member could start, and that nothing but zeros follows: padding, which most
// programs ignore. It reads them.
func (g *Gzip) OnlyZerosLeft() bool {
	for g.zero {
		c, err := g.z.in.ReadByte()
		if err != nil {
			return err == io.EOF
		}
		g.zero = c == 0
	}
	return false
}

// header reads the header of the next member. The error is io.EOF when
// there is none.
func (g *Gzip) header() error {
	in := g.z.in
	var buf [512]byte
	_, err := io.ReadFull(in, buf[:10])
	g.zero = [10]byte(buf[:10]) == [10]byte{}
	if err != nil {
		return err
	}
	if buf[0] != 0x1f || buf[1] != 0x8b || buf[2] != 8 {
		return gzip.ErrHeader
	}
	flags := buf[3]
	sum := crc32.ChecksumIEEE(buf[:10])
	if flags&4 != 0 { // extra data
		if _, err := io.ReadFull(in, buf[:2]); err != nil {
			return unexpected(err)
		}
		sum = crc32.Update(sum, crc32.IEEETable, buf[:2])
		for left := int(binary.LittleEndian.Uint16(buf[:2])); left > 0; {
			b := buf[:min(left, len(buf))]
			if _, err := io.ReadFull(in, b); err != nil {
				return unexpected(err)
			}
			sum = crc32.Update(sum, crc32.IEEETable, b)
			left -= len(b)
		}
	}
	for _, flag := range []byte{8, 16} { // file name, comment
		if flags&flag == 0 {
			continue
		}
		for i := 0; ; i++ {
			if i >= len(buf) {
				return gzip.ErrHeader
			}
			c, err := in.ReadByte()
			if err != nil {
				return unexpected(err)
			}
			buf[i] = c
			if c == 0 {
				sum = crc32.Update(sum, crc32.IEEETable, buf[:i+1])
				break
			}
		}
	}
	if flags&2 != 0 { // header checksum
		if _, err := io.ReadFull(in, buf[:2]); err != nil {
			return unexpected(err)
		}
		if binary.LittleEndian.Uint16(buf[:2]) != uint16(sum) {
			return gzip.ErrHeader
		}
	}
	g.sum, g.size = 0, 0
	g.z.restart()
	return nil
}
