package inspect

import (
	"bytes"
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
