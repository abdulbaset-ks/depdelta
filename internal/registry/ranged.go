package registry

import (
	"context"
	"errors"
	"io"

	"github.com/abdulbaset-ks/depdelta/internal/httpx"
)

// Ranged is a zip archive of which only the parts that are read are
// downloaded. Most of a large wheel is compiled code, of which the inspection
// only looks at the first bytes.
//
// The registry's digest covers the whole file, so it is not checked. That
// takes nothing away from the result: pip checks it before it installs the
// file, so what pip accepts is the file the registry describes, and a server
// that sends something else here only makes a difference if it can also forge
// the digest.
type Ranged interface {
	io.Reader
	io.ReaderAt
	Size() int64
}

const (
	// minRanged is the size from which reading parts is worth the extra
	// requests.
	minRanged = 1 << 20
	// tailSize is what is read first, from the end: the directory of the
	// archive, and more.
	tailSize = 128 << 10
	// firstPart is how much is read at a new place: more than the 64 KB the
	// decompressor asks for at once. Reading on from there
	// takes twice as much each time, up to maxPart.
	firstPart = 96 << 10
	maxPart   = 4 << 20
	// maxParts bounds the requests for one archive.
	maxParts = 40
	// perPart is how much of the archive a request should save: waiting for an
	// answer takes about as long as downloading this much.
	perPart = 1 << 20
)

var errTooManyParts = errors.New("too many parts")

// readRanged runs the functions in read on parts of the archive. It reports
// false if that failed, and what they found must then be thrown away.
func (c *Client) readRanged(ctx context.Context, a Archive, read []func(Archive, io.Reader)) bool {
	for _, fn := range read {
		r := &ranged{ctx: ctx, http: c.HTTP, url: a.url, size: a.size}
		if fn(a, r); r.err != nil || r.parts == 0 {
			return false
		}
	}
	return true
}

type ranged struct {
	ctx  context.Context
	http *httpx.Client
	url  string
	size int64

	tail  []byte // the end of the file
	part  []byte // the last part read
	at    int64  // where part starts
	next  int64  // how much to read if reading goes on after part
	pos   int64  // for Read
	parts int
	etag  string
	err   error // the first error; the archive must then be read in another way
}

func (r *ranged) Size() int64 { return r.size }

func (r *ranged) Read(b []byte) (int, error) {
	n, err := r.ReadAt(b[:min(int64(len(b)), max(0, r.size-r.pos))], r.pos)
	if r.pos += int64(n); err == nil && n == 0 && len(b) > 0 {
		err = io.EOF
	}
	return n, err
}

func (r *ranged) ReadAt(b []byte, off int64) (n int, err error) {
	if r.err != nil {
		return 0, r.err
	}
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	tailAt := max(0, r.size-tailSize)
	for n < len(b) {
		at := off + int64(n)
		if at >= r.size {
			return n, io.EOF
		}
		switch {
		case at >= tailAt:
			if r.tail == nil {
				if r.tail, err = r.fetch(tailAt, r.size); err != nil {
					return n, err
				}
			}
			n += copy(b[n:], r.tail[at-tailAt:])
		case at >= r.at && at < r.at+int64(len(r.part)):
			n += copy(b[n:], r.part[at-r.at:])
		default:
			end := r.at + int64(len(r.part))
			if r.part != nil && at >= end && at < end+firstPart {
				r.next = min(2*r.next, maxPart)
			} else {
				r.next = firstPart
			}
			part, err := r.fetch(at, min(at+r.next, tailAt))
			if err != nil {
				return n, err
			}
			r.part, r.at = part, at
		}
	}
	return n, nil
}

func (r *ranged) fetch(from, to int64) ([]byte, error) {
	if r.parts++; int64(r.parts) > min(maxParts, 4+r.size/perPart) {
		r.err = errTooManyParts
		return nil, r.err
	}
	b := make([]byte, to-from)
	etag, err := r.http.Range(r.ctx, r.url, b, from, r.size)
	if err == nil && r.parts > 1 && etag != r.etag {
		err = httpx.ErrNoRange // another file by now
	}
	if err != nil {
		r.err = err
		return nil, err
	}
	r.etag = etag
	return b, nil
}
