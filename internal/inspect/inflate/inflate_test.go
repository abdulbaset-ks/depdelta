package inflate

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"fmt"
	"io"
	"math/rand"
	"os"
	"testing"
	"testing/iotest"
)

// read returns everything r gives and the error that ended it.
func read(r io.Reader, err error) ([]byte, string) {
	if err != nil {
		return nil, err.Error()
	}
	var out bytes.Buffer
	_, err = io.CopyBuffer(struct{ io.Writer }{&out}, struct{ io.Reader }{io.LimitReader(r, 32<<20)}, make([]byte, 7001))
	return out.Bytes(), fmt.Sprintf("%T %v", err, err)
}

func readers(data []byte) map[string]func() io.Reader {
	return map[string]func() io.Reader{
		"whole":   func() io.Reader { return bytes.NewReader(data) },
		"halves":  func() io.Reader { return iotest.HalfReader(bytes.NewReader(data)) },
		"dataerr": func() io.Reader { return iotest.DataErrReader(bytes.NewReader(data)) },
		"timeout": func() io.Reader { return io.MultiReader(bytes.NewReader(data), iotest.ErrReader(iotest.ErrTimeout)) },
	}
}

// same compares both readers with the standard library on data.
func same(t testing.TB, data []byte) {
	t.Helper()
	for name, open := range readers(data) {
		want, wantErr := read(flate.NewReader(open()), nil)
		got, gotErr := read(NewReader(open()), nil)
		if !bytes.Equal(got, want) || gotErr != wantErr {
			t.Fatalf("flate, %s: %d bytes and %q, want %d bytes and %q", name, len(got), gotErr, len(want), wantErr)
		}
		std, err := gzip.NewReader(open())
		want, wantErr = read(std, err)
		mine, err := NewGzip(open())
		got, gotErr = read(mine, err)
		if !bytes.Equal(got, want) || gotErr != wantErr {
			t.Fatalf("gzip, %s: %d bytes and %q, want %d bytes and %q", name, len(got), gotErr, len(want), wantErr)
		}
	}
}

func deflate(data []byte, level int) []byte {
	var b bytes.Buffer
	w, _ := flate.NewWriter(&b, level)
	_, _ = w.Write(data)
	_ = w.Close()
	return b.Bytes()
}

// samples are inputs that make every kind of block and match.
func samples() [][]byte {
	rng := rand.New(rand.NewSource(1))
	noise := make([]byte, 200_000)
	rng.Read(noise)
	var text, few, skewed []byte
	for len(text) < 500_000 {
		text = fmt.Appendf(text, "func f%d(a, b int) { return a*%d + b }\n", rng.Intn(5000), rng.Intn(100))
		few = append(few, "ab"[rng.Intn(2)])
		n := 0 // rare bytes get codes of the full 15 bits
		for n < 255 && rng.Intn(3) > 0 {
			n++
		}
		skewed = append(skewed, byte(n))
	}
	source, _ := os.ReadFile("inflate.go")
	out := [][]byte{nil, {1}, noise, text, few, skewed, source, make([]byte, 300_000), bytes.Repeat([]byte("abc"), 100_000),
		append(append(append([]byte{}, noise[:40000]...), text[:100000]...), noise[:40000]...)}
	for d := range 40 {
		out = append(out, bytes.Repeat(noise[:d+1], 2000/(d+1)))
	}
	// The same data again from just within and just out of reach.
	for _, gap := range []int{window - 300, window - 1, window, window + 1} {
		out = append(out, append(append(append([]byte{}, noise[:200]...), noise[1000:1000+gap-200]...), noise[:200]...))
	}
	return out
}

func TestSameAsStandard(t *testing.T) {
	for _, s := range samples() {
		for _, level := range []int{flate.HuffmanOnly, flate.NoCompression, 1, 6, 9} {
			d := deflate(s, level)
			if got, err := read(NewReader(bytes.NewReader(d)), nil); !bytes.Equal(got, s) || err != "<nil> <nil>" {
				t.Fatalf("level %d: %d bytes and %q, want %d", level, len(got), err, len(s))
			}
			same(t, d)
			var b bytes.Buffer
			for range 2 {
				w := gzip.NewWriter(&b)
				w.Name, w.Comment, w.Extra = "name", "comment", make([]byte, 700)
				_, _ = w.Write(s)
				_ = w.Close()
			}
			same(t, b.Bytes())
			same(t, append(b.Bytes(), "trailing data"...))
		}
	}
}

// TestDamaged changes, cuts and joins valid streams: the output up to the
// damage and the error, with its offset, must be those of the standard library.
func TestDamaged(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	rounds := 40
	if testing.Short() {
		rounds = 5
	}
	for _, s := range samples() {
		for _, level := range []int{flate.HuffmanOnly, 1, 9} {
			d := deflate(s[:min(len(s), 150_000)], level)
			for range rounds {
				bad := append([]byte{}, d...)
				switch rng.Intn(4) {
				case 0:
					bad = bad[:rng.Intn(len(bad))]
				case 1:
					bad[rng.Intn(min(len(bad), 100))] ^= 1 << rng.Intn(8)
				default:
					bad[rng.Intn(len(bad))] ^= byte(1 + rng.Intn(255))
				}
				want, wantErr := read(flate.NewReader(bytes.NewReader(bad)), nil)
				got, gotErr := read(NewReader(bytes.NewReader(bad)), nil)
				if !bytes.Equal(got, want) || gotErr != wantErr {
					t.Fatalf("%d bytes and %q, want %d bytes and %q", len(got), gotErr, len(want), wantErr)
				}
			}
		}
	}
}

// TestDiscard skips parts of gzip data, valid and damaged, and reads the
// rest: what is read and the error must be as without skipping.
func TestDiscard(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	for _, s := range samples() {
		var b bytes.Buffer
		for range 2 {
			w := gzip.NewWriter(&b)
			_, _ = w.Write(s)
			_ = w.Close()
		}
		for round := range 6 {
			data := append([]byte{}, b.Bytes()...)
			if round%2 == 1 {
				data[10+rng.Intn(len(data)-10)] ^= 4
			}
			mine, err := NewGzip(bytes.NewReader(data))
			std, stdErr := gzip.NewReader(bytes.NewReader(data))
			if err != nil || stdErr != nil {
				t.Fatal(err, stdErr)
			}
			for range 5 {
				n := rng.Int63n(int64(len(s)) + 10)
				want, _ := io.CopyN(io.Discard, std, n)
				if got := mine.Discard(n); got != want {
					t.Fatalf("skipped %d of %d, want %d", got, n, want)
				}
				buf, buf2 := make([]byte, rng.Intn(1000)), make([]byte, 1000)
				got, err := io.ReadFull(mine, buf)
				want2, wantErr := io.ReadFull(std, buf2[:len(buf)])
				if got != want2 || err != wantErr || !bytes.Equal(buf[:got], buf2[:got]) {
					t.Fatalf("read %d, %v, want %d, %v", got, err, want2, wantErr)
				}
			}
		}
	}
}

// TestReset: a reader that failed or stopped halfway starts clean.
func TestReset(t *testing.T) {
	s := samples()[3]
	good, bad := deflate(s, 6), deflate(s, 6)
	bad[len(bad)/2] ^= 0xff
	z := NewReader(bytes.NewReader(bad))
	_, _ = io.Copy(io.Discard, z)
	z.Reset(bytes.NewReader(good))
	_, _ = io.CopyN(io.Discard, z, 1000)
	z.Reset(bytes.NewReader(good))
	if got, err := io.ReadAll(z); err != nil || !bytes.Equal(got, s) {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
}

func FuzzSameAsStandard(f *testing.F) {
	for _, s := range samples() {
		s = s[:min(len(s), 3000)]
		for _, level := range []int{flate.HuffmanOnly, flate.NoCompression, 1, 9} {
			d := deflate(s, level)
			f.Add(d)
			f.Add(append([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0}, d...))
		}
	}
	f.Add([]byte{5, 0xe0, 0x81, 8, 0, 0, 0, 0, 0x20, 0x7f, 0xeb, 0}) // empty distance code
	f.Fuzz(func(t *testing.T, data []byte) {
		same(t, data)
		// Long enough for the fast loop to see the damage.
		same(t, append(append([]byte{}, data...), make([]byte, 100)...))
	})
}

func BenchmarkRead(b *testing.B) {
	path := os.Getenv("INFLATE_BENCH") // a .tgz file
	if path == "" {
		b.Skip("INFLATE_BENCH is not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		b.Fatal(err)
	}
	for name, open := range map[string]func(io.Reader) (io.Reader, error){
		"standard": func(r io.Reader) (io.Reader, error) { return gzip.NewReader(r) },
		"inflate":  func(r io.Reader) (io.Reader, error) { return NewGzip(r) },
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				r, err := open(bytes.NewReader(data))
				if err != nil {
					b.Fatal(err)
				}
				var n int64
				if g, ok := r.(*Gzip); ok {
					n = g.Discard(1 << 62)
				} else if n, err = io.Copy(io.Discard, r); err != nil {
					b.Fatal(err)
				}
				b.SetBytes(n)
			}
		})
	}
}
