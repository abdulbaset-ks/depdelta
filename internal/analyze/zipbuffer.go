package analyze

import (
	"io"
	"os"
	"sync"
	"sync/atomic"
)

// maxZipMemory is the largest zip archive held in memory. Unlike a tar, a
// zip can only be read once all of it is there, so a larger one goes to a
// temporary file.
const maxZipMemory = 32 << 20

// maxZipsMemory is what all zip archives being inspected at the same time
// may hold in memory. One that finds no room goes to a temporary file too.
const maxZipsMemory = 12 << 20

const zipBlockSize = 256 << 10

type zipBlock [zipBlockSize]byte

var (
	zipBlocks    = sync.Pool{New: func() any { return new(zipBlock) }}
	zipBlocksOut atomic.Int64 // blocks in use, over all archives
)

// zipBuffer holds an archive in blocks that are used again for others.
type zipBuffer struct {
	blocks []*zipBlock
	size   int64
}

func (z *zipBuffer) ReadAt(p []byte, off int64) (n int, err error) {
	for n < len(p) && off < z.size {
		m := copy(p[n:], z.blocks[off/zipBlockSize][off%zipBlockSize:min(zipBlockSize, z.size-off/zipBlockSize*zipBlockSize)])
		n += m
		off += int64(m)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (z *zipBuffer) release() {
	for _, b := range z.blocks {
		zipBlocks.Put(b)
	}
	zipBlocksOut.Add(-int64(len(z.blocks)))
	z.blocks, z.size = nil, 0
}

// bufferZip makes a downloaded zip readable at any offset. done frees what
// it takes.
func bufferZip(r io.Reader) (at io.ReaderAt, size int64, done func(), err error) {
	z := &zipBuffer{}
	var f *os.File
	for {
		full := z.size == int64(len(z.blocks))*zipBlockSize
		if full && (z.size >= maxZipMemory || zipBlocksOut.Load()*zipBlockSize >= maxZipsMemory) {
			if f, err = os.CreateTemp("", "depdelta-*.zip"); err == nil {
				break
			}
			if z.size >= maxZipMemory {
				// An archive of just this size still fits.
				var one [1]byte
				_, end := io.ReadFull(r, one[:])
				if end == io.EOF {
					return z, z.size, z.release, nil
				}
				z.release()
				if end != nil {
					err = end
				}
				return nil, 0, nil, err
			}
		}
		if full {
			z.blocks = append(z.blocks, zipBlocks.Get().(*zipBlock))
			zipBlocksOut.Add(1)
		}
		n, err := r.Read(z.blocks[len(z.blocks)-1][z.size%zipBlockSize:])
		z.size += int64(n)
		if err == io.EOF {
			return z, z.size, z.release, nil
		}
		if err != nil {
			z.release()
			return nil, 0, nil, err
		}
	}
	done = func() {
		f.Close()
		os.Remove(f.Name())
	}
	size, err = io.Copy(f, io.MultiReader(io.NewSectionReader(z, 0, z.size), r))
	z.release()
	if err != nil {
		done()
		return nil, 0, nil, err
	}
	return f, size, done, nil
}
