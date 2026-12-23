package inspect

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"strings"
)

// maxZipDir bounds the directory of a zip archive, which archive/zip reads
// into memory at once: enough for MaxFiles files with long names.
const maxZipDir = 32 << 20

// zipEnd checks that the end of a zip archive can be read in one way only.
// Python and Go look for the directory in different places when the archive
// has two, or data around it.
func (c *collector) zipEnd(r io.ReaderAt, size int64) error {
	tail := make([]byte, min(size, zipTail+76)) // 76: what a large archive has before the end record
	if _, err := io.ReadFull(io.NewSectionReader(r, size-int64(len(tail)), int64(len(tail))), tail); err != nil {
		return err
	}
	at := bytes.LastIndex(tail, []byte("PK\x05\x06"))
	if at < 0 || at+22 > len(tail) {
		return errors.New("not a zip archive")
	}
	end, u32 := tail[at:], binary.LittleEndian.Uint32
	if len(end) != 22+int(binary.LittleEndian.Uint16(end[20:])) {
		c.odd("data after its end", "")
	}
	files, dirSize, dirAt := uint64(binary.LittleEndian.Uint16(end[10:])), uint64(u32(end[12:])), uint64(u32(end[16:]))
	pos := uint64(size) - uint64(len(end))
	if at >= 20 && bytes.HasPrefix(tail[at-20:], []byte("PK\x06\x07")) {
		// Records for large archives. Python uses them whenever they are
		// there, Go when a number did not fit, so they must say the same.
		u64 := binary.LittleEndian.Uint64
		same := at >= 76 && bytes.HasPrefix(tail[at-76:], []byte("PK\x06\x06")) && u64(tail[at-12:]) == pos-76
		if same {
			large := tail[at-76:]
			same = (files == 1<<16-1 || files == u64(large[32:])) &&
				(dirSize == 1<<32-1 || dirSize == u64(large[40:])) &&
				(dirAt == 1<<32-1 || dirAt == u64(large[48:]))
			files, dirSize, dirAt = u64(large[32:]), u64(large[40:]), u64(large[48:])
		}
		if !same {
			c.odd("two directories", "")
		}
		pos -= 76
	}
	if dirSize > maxZipDir {
		c.miss("the archive holds too many files")
		return errStop
	}
	if dirAt+dirSize != pos {
		c.odd("data around its directory", "")
		// What Go reads may be as large as what lies between.
		if dirAt < pos && pos-dirAt > maxZipDir {
			return errStop
		}
	}
	return nil
}

// zipName checks that a file has one name. Python cuts names at a NUL and
// prefers the one in the "Unicode path" field.
func (c *collector) zipName(f *zip.File) {
	if strings.IndexByte(f.Name, 0) >= 0 {
		c.odd("a file with two names", f.Name)
	}
	for extra := f.Extra; len(extra) >= 4; {
		id, n := binary.LittleEndian.Uint16(extra), int(binary.LittleEndian.Uint16(extra[2:]))
		if extra = extra[4:]; n > len(extra) {
			return
		}
		field := extra[:n]
		extra = extra[n:]
		if id == 0x7075 && n >= 5 && binary.LittleEndian.Uint32(field[1:]) == crc32.ChecksumIEEE([]byte(f.Name)) && string(field[5:]) != f.Name {
			c.odd("a file with two names", f.Name)
		}
	}
}
