package inspect

import (
	"bytes"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// Security audit proof: findHiddenCode looks back to the start of the line
// at every run of spaces, so one long line costs quadratic time. Doubling the
// input should about double the time; here it takes about four times as long.
func TestAuditHiddenCodeScanIsLinear(t *testing.T) {
	cost := func(size int) time.Duration {
		b := bytes.Repeat([]byte("x          "), size/11) // no newline
		best := time.Hour
		for i := 0; i < 3; i++ {
			start := time.Now()
			findHiddenCode(b)
			best = min(best, time.Since(start))
		}
		return best
	}
	small, large := cost(32<<10), cost(128<<10)
	t.Logf("32 KiB: %v, 128 KiB: %v (%.1f times)", small, large, float64(large)/float64(small))
	if large > 8*small {
		t.Errorf("4 times the input took %.1f times as long; a file may be 2 MiB and an archive 64 MiB", float64(large)/float64(small))
	}
}

// ---- the linear scans give the results of the plain ones they replaced ----

func plainHiddenCode(b []byte) int {
	for i := 0; i < len(b); {
		j := bytes.Index(b[i:], []byte("          "))
		if j < 0 {
			return -1
		}
		start := i + j
		k := start
		for k < len(b) && (b[k] == ' ' || b[k] == '\t') {
			k++
		}
		lineStart := bytes.LastIndexByte(b[:start], '\n') + 1
		if k-start >= 150 && k < len(b) && b[k] != '\n' && b[k] != '\r' && start > lineStart &&
			len(bytes.TrimSpace(b[lineStart:start])) > 0 {
			return k
		}
		i = k + 1
	}
	return -1
}

func plainInComment(text []byte, off int) bool {
	start := bytes.LastIndexByte(text[:off], '\n') + 1
	return off-start <= 400 && inComment(text[start:], off-start)
}

func plainLine(text []byte, off int) (int, string) {
	start := bytes.LastIndexByte(text[:off], '\n') + 1
	end := bytes.IndexByte(text[off:], '\n')
	if end < 0 {
		end = len(text)
	} else {
		end += off
	}
	if end-start > 160 {
		start = max(start, off-60)
		end = min(end, off+100)
	}
	return bytes.Count(text[:off], []byte("\n")) + 1, shorten(string(text[start:end]))
}

func TestLinearScansMatchPlainOnes(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	pieces := []string{"x", "\n", "\t", "\r\n", "\v", " ", " ", "\xff", "// ", "#", "eval(", " ",
		strings.Repeat(" ", 9), strings.Repeat(" ", 10), strings.Repeat(" ", 149), strings.Repeat(" ", 150), strings.Repeat(" ", 200),
		strings.Repeat("y", 100), strings.Repeat("z", 161), strings.Repeat("w", 401)}
	hidden := 0
	for i := 0; i < 20000; i++ {
		var b []byte
		for n := rng.IntN(12); n >= 0; n-- {
			b = append(b, pieces[rng.IntN(len(pieces))]...)
		}
		got, want := findHiddenCode(b), plainHiddenCode(b)
		if got != want {
			t.Fatalf("findHiddenCode(%q) = %d, want %d", b, got, want)
		}
		if got >= 0 {
			hidden++
		}
		off := rng.IntN(len(b))
		if got, want := inComment(b, off), plainInComment(b, off); got != want {
			t.Fatalf("inComment(%q, %d) = %v, want %v", b, off, got, want)
		}
		line, snippet := newLineIndex(b).at(off)
		if wantLine, want := plainLine(b, off); line != wantLine || snippet != want {
			t.Fatalf("line at %d of %q = %d %q, want %d %q", off, b, line, snippet, wantLine, want)
		}
	}
	if hidden < 500 {
		t.Errorf("only %d samples hide code; the test proves little", hidden)
	}
	long := bytes.Repeat([]byte("ab\ncd"), 5000)
	for off := 0; off < len(long); off += 997 {
		line, _ := newLineIndex(long).at(off)
		if want, _ := plainLine(long, off); line != want {
			t.Fatalf("line at %d = %d, want %d", off, line, want)
		}
	}
}
