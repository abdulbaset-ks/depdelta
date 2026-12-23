package registry

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/httpx"
	"github.com/abdulbaset-ks/depdelta/internal/inspect"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// makeWheel makes an archive with code files around large compiled ones.
func makeWheel(t *testing.T, programs, each int) []byte {
	t.Helper()
	rng := rand.New(rand.NewSource(1))
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := range programs {
		so := append([]byte("\x7fELF\x00"), make([]byte, each)...)
		rng.Read(so[5:])
		for name, data := range map[string][]byte{fmt.Sprintf("x/lib%d.so", i): so, fmt.Sprintf("x/m%d.py", i): []byte("import os\n")} {
			w, err := zw.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write(data)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestLargeWheelIsReadInParts(t *testing.T) {
	few, many := makeWheel(t, 3, 2<<20), makeWheel(t, 40, 400<<10)
	for _, tc := range []struct {
		name  string
		body  []byte
		size  int // what the registry says
		serve func(w http.ResponseWriter, r *http.Request, body []byte, request int)
		parts bool // whether parts are enough
		bad   bool // a wrong digest
	}{
		{"parts", few, len(few), nil, true, false},
		{"no parts from the server", few, len(few), func(w http.ResponseWriter, r *http.Request, body []byte, _ int) { _, _ = w.Write(body) }, false, false},
		{"no parts, wrong digest", few, len(few), func(w http.ResponseWriter, r *http.Request, body []byte, _ int) { _, _ = w.Write(body) }, false, true},
		{"other size than announced", few, len(few) + 1, nil, false, false},
		{"file changes meanwhile", few, len(few), func(w http.ResponseWriter, r *http.Request, body []byte, n int) {
			w.Header().Set("ETag", fmt.Sprintf(`"%d"`, n))
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
		}, false, false},
		{"fails after the first part", few, len(few), func(w http.ResponseWriter, r *http.Request, body []byte, n int) {
			if n > 1 && r.Header.Get("Range") != "" {
				http.Error(w, "no", http.StatusForbidden)
				return
			}
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
		}, false, false},
		{"too many parts", many, len(many), nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sum := sha256.Sum256(tc.body)
			if tc.bad {
				sum[0]++
			}
			requests, whole, sent := 0, 0, 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/x.whl" {
					fmt.Fprintf(w, `{"urls":[{"packagetype":"bdist_wheel","filename":"x-1-py3-none-any.whl","url":"http://%s/x.whl","size":%d,"digests":{"sha256":"%s"}}]}`,
						r.Host, tc.size, hex.EncodeToString(sum[:]))
					return
				}
				requests++
				if r.Header.Get("Range") == "" {
					whole++
				}
				cw := &counting{w, &sent}
				if tc.serve != nil {
					tc.serve(cw, r, tc.body, requests)
					return
				}
				http.ServeContent(cw, r, "", time.Time{}, bytes.NewReader(tc.body))
			}))
			defer srv.Close()
			c := &Client{PyPIURL: srv.URL, HTTP: &httpx.Client{HTTP: http.DefaultClient}}
			var got *inspect.Contents
			r, err := c.Fetch(context.Background(), lockfile.Package{Name: "x", Version: "1", Ecosystem: lockfile.PyPI}, func(a Archive, r io.Reader) {
				if ra, ok := r.(Ranged); ok {
					got = inspect.ReadZip(ra, ra.Size(), lockfile.PyPI, inspect.DefaultLimits)
					return
				}
				b, _ := io.ReadAll(r)
				got = inspect.ReadZip(bytes.NewReader(b), int64(len(b)), lockfile.PyPI, inspect.DefaultLimits)
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Archives[0].Err; errors.Is(err, ErrDigest) != tc.bad || err != nil && !tc.bad {
				t.Fatalf("archive error %v", err)
			}
			want := inspect.ReadZip(bytes.NewReader(tc.body), int64(len(tc.body)), lockfile.PyPI, inspect.DefaultLimits)
			if !reflect.DeepEqual(got.Files, want.Files) || !reflect.DeepEqual(got.Missed, want.Missed) {
				t.Error("the parts give another result than the whole archive")
			}
			if (whole == 0) != tc.parts {
				t.Errorf("%d downloads of the whole archive", whole)
			}
			if tc.parts && sent > len(tc.body)/3 {
				t.Errorf("sent %d of %d bytes", sent, len(tc.body))
			}
		})
	}
}

type counting struct {
	http.ResponseWriter
	n *int
}

func (c *counting) Write(b []byte) (int, error) { *c.n += len(b); return c.ResponseWriter.Write(b) }

// Parts read in any order give the bytes of the file.
func TestRangedReadAt(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	body := make([]byte, 3<<20)
	rng.Read(body)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
	}))
	defer srv.Close()
	for range 60 {
		r := &ranged{ctx: context.Background(), http: httpx.New(), url: srv.URL, size: int64(len(body))}
		for range 20 {
			off, b := rng.Int63n(r.size+10), make([]byte, rng.Intn(300<<10))
			n, err := r.ReadAt(b, off)
			end := min(off+int64(len(b)), r.size)
			if r.err != nil {
				break // too many parts
			}
			if want := max(0, end-off); int64(n) != want || !bytes.Equal(b[:n], body[min(off, r.size):min(off, r.size)+want]) || (n < len(b)) != (err == io.EOF) {
				t.Fatalf("ReadAt(%d bytes, %d) = %d, %v", len(b), off, n, err)
			}
		}
	}
	r := &ranged{ctx: context.Background(), http: httpx.New(), url: srv.URL, size: int64(len(body))}
	if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, body) {
		t.Errorf("reading it all: %d bytes, %v", len(got), err)
	}
}
