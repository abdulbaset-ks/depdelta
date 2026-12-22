package analyze

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"path/filepath"
	"sync"
	"testing"
	"testing/iotest"
)

func TestBufferZipKeepsContent(t *testing.T) {
	data := make([]byte, maxZipMemory+5)
	rand.New(rand.NewSource(1)).Read(data)
	check := func(size int) {
		at, n, done, err := bufferZip(iotest.HalfReader(bytes.NewReader(data[:size])))
		if err != nil || n != int64(size) {
			t.Errorf("size %d: got %d, %v", size, n, err)
			return
		}
		defer done()
		got, err := io.ReadAll(io.NewSectionReader(at, 0, n))
		if err != nil || !bytes.Equal(got, data[:size]) {
			t.Errorf("size %d: content differs, %v", size, err)
		}
		part := make([]byte, 700)
		if off := int64(size - 300); off >= 0 {
			if m, err := at.ReadAt(part, off); m != 300 || err != io.EOF || !bytes.Equal(part[:m], data[off:size]) {
				t.Errorf("size %d: read %d bytes at the end, %v", size, m, err)
			}
		}
	}
	// Several at the same time, so that some find no room in memory.
	for range 2 {
		var wg sync.WaitGroup
		for _, size := range []int{0, 1, zipBlockSize - 1, zipBlockSize, zipBlockSize + 1, 5 << 20, 20 << 20, 30 << 20, maxZipMemory, maxZipMemory + 5} {
			wg.Go(func() { check(size) })
		}
		wg.Wait()
	}
	if n := zipBlocksOut.Load(); n != 0 {
		t.Errorf("%d blocks were not given back", n)
	}
	// Without a folder for temporary files, what fits in memory still works.
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	t.Setenv("TMP", filepath.Join(t.TempDir(), "missing"))
	check(maxZipMemory)
	if _, _, _, err := bufferZip(bytes.NewReader(data)); err == nil {
		t.Error("no error for an archive that fits nowhere")
	}
	if _, _, _, err := bufferZip(io.MultiReader(bytes.NewReader(data[:1000]), iotest.ErrReader(iotest.ErrTimeout))); !errors.Is(err, iotest.ErrTimeout) {
		t.Errorf("a failed download gave %v", err)
	}
	if n := zipBlocksOut.Load(); n != 0 {
		t.Errorf("%d blocks were not given back", n)
	}
}
