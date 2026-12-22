package registry

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/httpx"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

func TestPickWheels(t *testing.T) {
	names := func(fs []pypiFile) (out []string) {
		for _, f := range fs {
			out = append(out, f.Filename)
		}
		return out
	}
	files := func(names ...string) (out []pypiFile) {
		for _, n := range names {
			out = append(out, pypiFile{Filename: n})
		}
		return out
	}
	tests := []struct {
		name     string
		in, want []string
	}{
		{"few: all", []string{"a-1-py2-none-any.whl", "a-1-py3-none-any.whl"}, []string{"a-1-py2-none-any.whl", "a-1-py3-none-any.whl"}},
		{"many: one per system", []string{
			"a-1-cp39-cp39-macosx_10_9_x86_64.whl", "a-1-cp313-cp313-macosx_11_0_arm64.whl",
			"a-1-cp39-cp39-manylinux2014_x86_64.whl", "a-1-cp313-cp313-manylinux_2_28_x86_64.whl", "a-1-cp313-cp313-musllinux_1_2_aarch64.whl",
			"a-1-cp313-cp313t-manylinux_2_28_x86_64.whl", "a-1-cp313-cp313-win32.whl", "a-1-cp310-cp310-win_amd64.whl", "a-1-cp313-cp313-win_amd64.whl",
		}, []string{"a-1-cp313-cp313-macosx_11_0_arm64.whl", "a-1-cp313-cp313-manylinux_2_28_x86_64.whl", "a-1-cp313-cp313-win_amd64.whl"}},
		{"many pure ones", []string{"a-1-py37-none-any.whl", "a-1-py38-none-any.whl", "a-1-py39-none-any.whl", "a-1-py310-none-any.whl", "a-1-py311-none-any.whl"},
			[]string{"a-1-py37-none-any.whl", "a-1-py38-none-any.whl", "a-1-py39-none-any.whl", "a-1-py311-none-any.whl"}},
		{"odd names", []string{"a.whl", "b.whl", "c.whl", "d.whl", "e.whl"}, []string{"a.whl"}},
	}
	for _, tt := range tests {
		if got := names(pickWheels(files(tt.in...))); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestFetchVerifiesTheWholeFile(t *testing.T) {
	body := "archive, and what follows it"
	sum := sha512.Sum512([]byte(body))
	good := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good/1":
			fmt.Fprintf(w, `{"dist":{"tarball":"http://%s/t","integrity":"sha1-x %s"}}`, r.Host, good)
		case "/bad/1":
			fmt.Fprintf(w, `{"dist":{"tarball":"http://%s/t","integrity":"sha512-AAAA"}}`, r.Host)
		case "/big/1":
			fmt.Fprintf(w, `{"dist":{"tarball":"http://%s/big"}}`, r.Host)
		case "/t":
			_, _ = io.WriteString(w, body)
		case "/big":
			w.Header().Set("Content-Length", fmt.Sprint(MaxArchive+1))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &Client{NpmURL: srv.URL, HTTP: httpx.New()}
	for name, want := range map[string]error{"good": nil, "bad": ErrDigest, "big": httpx.ErrTooLarge} {
		// A reader that stops early must not cut the digest short.
		r, err := c.Fetch(context.Background(), lockfile.Package{Name: name, Version: "1", Ecosystem: lockfile.Npm}, func(_ Archive, r io.Reader) {
			_, _ = io.ReadFull(r, make([]byte, 3))
		})
		if err != nil || len(r.Archives) != 1 {
			t.Fatalf("%s: %+v, %v", name, r, err)
		}
		if got := r.Archives[0].Err; !errors.Is(got, want) || (want == nil) != (got == nil) {
			t.Errorf("%s: archive error %v, want %v", name, got, want)
		}
	}
	if _, err := c.Fetch(context.Background(), lockfile.Package{Name: "gone", Version: "1", Ecosystem: lockfile.Npm}); !errors.Is(err, httpx.ErrNotFound) {
		t.Errorf("missing package: %v", err)
	}
}
