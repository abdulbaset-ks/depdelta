//go:build bench

// Package bench holds depdelta's reproducible benchmark harness. It is
// built only with the "bench" tag, so it never runs in the normal test
// suite. bench_test.go explains how to record and replay.
//
// Network traffic is recorded once per scenario into a cassette and then
// replayed through a RoundTripper installed as http.DefaultTransport, with
// a fixed latency per request and a shared bandwidth limit, so the number
// of requests, their order and their concurrency cost time like on a real
// network. A request missing from the cassette fails the run.
//
// A cassette is a small index (DIR/cassettes/SCENARIO.json) plus one file
// per response body (DIR/cassettes/bodies/SHA256), holding the bytes as they
// were on the wire. Bodies are streamed from disk, never held in memory, so
// the harness adds little to the memory being measured.
package bench

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/registry"
)

// entry is one recorded HTTP exchange.
type entry struct {
	Status        int         `json:"status"`
	Header        http.Header `json:"header"`
	ContentLength int64       `json:"content_length"` // as the server sent it; -1 if unknown
	Wire          int64       `json:"wire"`           // body bytes on the wire
	Gzip          bool        `json:"gzip,omitempty"` // the transport decompresses it
	Body          string      `json:"body,omitempty"` // file name under bodies/
	// Omitted bodies are larger than depdelta's download limit. It refuses
	// them from Content-Length without reading; a replay that does read one
	// fails.
	Omitted bool `json:"omitted,omitempty"`
	// RecordMs is how long the real download took; for information.
	RecordMs int64 `json:"record_ms"`
}

// cassette holds a scenario's recorded traffic and the clock it was
// recorded at, which replays reuse so age checks give the same answers.
type cassette struct {
	Now     time.Time         `json:"now"`
	Entries map[string]*entry `json:"entries"`

	dir   string // the cassettes folder
	name  string
	mu    sync.Mutex
	dirty bool
}

// requestKey identifies a request. Headers that change the answer are part
// of it, so a client that starts asking for something else is not served an
// old response.
func requestKey(req *http.Request, body []byte) string {
	k := req.Method + " " + req.URL.String()
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		k += " body:" + hex.EncodeToString(sum[:8])
	}
	if a := req.Header.Get("Accept"); a != "" && a != "application/json" && a != "*/*" {
		k += " accept:" + a
	}
	for _, h := range []string{"Range", "Accept-Encoding"} {
		if v := req.Header.Get(h); v != "" {
			k += " " + h + ":" + v
		}
	}
	return k
}

func loadCassette(dir, scenario string) (*cassette, error) {
	c := &cassette{dir: filepath.Join(dir, "cassettes"), name: scenario, Entries: map[string]*entry{}}
	b, err := os.ReadFile(filepath.Join(c.dir, scenario+".json"))
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(b, c)
}

func (c *cassette) save() error {
	c.mu.Lock()
	b, err := json.MarshalIndent(c, "", " ")
	c.mu.Unlock()
	if err != nil {
		return err
	}
	path := filepath.Join(c.dir, c.name+".json")
	if err := os.WriteFile(path+".tmp", b, 0o644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func (c *cassette) get(key string) *entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Entries[key]
}

func readBody(req *http.Request) ([]byte, error) {
	if req.Body == nil {
		return nil, nil
	}
	defer req.Body.Close()
	return io.ReadAll(req.Body)
}

// response answers req with e, as http.Transport would: compressed bodies
// are decompressed while they are read, with an unknown length.
func (e *entry) response(req *http.Request, body io.ReadCloser) *http.Response {
	resp := &http.Response{
		Status:        fmt.Sprintf("%d %s", e.Status, http.StatusText(e.Status)),
		StatusCode:    e.Status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        e.Header.Clone(),
		Body:          body,
		ContentLength: e.ContentLength,
		Request:       req,
	}
	if e.Gzip {
		resp.Body = &gunzipBody{src: body}
		resp.ContentLength = -1
		resp.Uncompressed = true
	}
	return resp
}

type gunzipBody struct {
	src io.ReadCloser
	zr  *gzip.Reader
}

func (g *gunzipBody) Read(p []byte) (int, error) {
	if g.zr == nil {
		zr, err := gzip.NewReader(g.src)
		if err != nil {
			return 0, err
		}
		g.zr = zr
	}
	return g.zr.Read(p)
}

func (g *gunzipBody) Close() error { return g.src.Close() }

// recorder serves entries already in the cassette and records the rest
// from the real network. Re-recording therefore only adds requests that a
// newer depdelta makes; responses already recorded never change.
type recorder struct {
	real http.RoundTripper
	c    *cassette
}

var keepHeaders = []string{"Content-Type", "Location", "Retry-After"}

// maxBodies is the disk budget for all recorded bodies.
const maxBodies = 5200 << 20

var bodiesUsed struct {
	sync.Mutex
	n int64
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := readBody(req)
	if err != nil {
		return nil, err
	}
	key := requestKey(req, body)
	e := r.c.get(key)
	// A body that an older depdelta was refused may be within today's limit.
	if e == nil || e.Omitted && e.ContentLength <= registry.MaxArchive {
		if e, err = r.fetch(req, body); err != nil {
			fmt.Fprintf(os.Stderr, "bench: recording %s: %v\n", key, err)
			return nil, err
		}
		// Rate limits and server errors are retried by the client; keep
		// only the final answer.
		if e.Status != http.StatusTooManyRequests && e.Status < 500 {
			r.c.mu.Lock()
			r.c.Entries[key] = e
			r.c.dirty = true
			r.c.mu.Unlock()
		}
	}
	b, err := (&replayer{c: r.c}).open(req.Context(), key, e)
	if err != nil {
		return nil, err
	}
	return e.response(req, b), nil
}

// fetch performs the real request and streams its body to disk. It ignores
// the caller's timeout, so a slow link does not lose a recording.
func (r *recorder) fetch(req *http.Request, body []byte) (*entry, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), 10*time.Minute)
	defer cancel()
	start := time.Now()
	out := req.Clone(ctx)
	if body != nil {
		out.Body = io.NopCloser(strings.NewReader(string(body)))
		out.ContentLength = int64(len(body))
	}
	if out.Header.Get("Accept-Encoding") == "" && out.Header.Get("Range") == "" {
		out.Header.Set("Accept-Encoding", "gzip") // as http.Transport does
	}
	resp, err := r.real.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	e := &entry{Status: resp.StatusCode, Header: http.Header{}, ContentLength: resp.ContentLength}
	for _, h := range keepHeaders {
		if v := resp.Header.Values(h); len(v) > 0 {
			e.Header[h] = v
		}
	}
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		if req.Header.Get("Accept-Encoding") == "" {
			e.Gzip = true
		} else {
			e.Header.Set("Content-Encoding", "gzip")
		}
	}
	if resp.ContentLength > registry.MaxArchive {
		e.Omitted = true
		return e, nil
	}
	dir := filepath.Join(r.c.dir, "bodies")
	f, err := os.CreateTemp(dir, "tmp-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name()) // fails after the rename, as intended
	h := sha256.New()
	e.Wire, err = io.Copy(io.MultiWriter(f, h), resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	bodiesUsed.Lock()
	bodiesUsed.n += e.Wire
	over := bodiesUsed.n > maxBodies
	bodiesUsed.Unlock()
	if over {
		return nil, errors.New("recorded bodies exceed the disk budget")
	}
	e.Body = hex.EncodeToString(h.Sum(nil))
	e.RecordMs = time.Since(start).Milliseconds()
	return e, os.Rename(f.Name(), filepath.Join(dir, e.Body))
}

// netModel is the simulated network a replay runs on.
type netModel struct {
	Latency   time.Duration // added to every request (round trips, TLS, server time)
	Bandwidth float64       // bytes per second, shared by all requests; 0 is unlimited
}

// chunk is how much of a body is transferred at a time.
const chunk = 64 << 10

var chunks = sync.Pool{New: func() any { b := make([]byte, chunk); return &b }}

// replayer serves a cassette on a simulated network and counts traffic.
// Headers arrive after the latency; the body then streams at the shared
// bandwidth as it is read, so bytes a client never reads cost nothing.
type replayer struct {
	c   *cassette
	net netModel
	// only, when set, holds the archives an older depdelta read. Any other is
	// announced as too large, so that both versions read the same archives.
	only *cassette

	mu       sync.Mutex
	linkFree time.Time
	seen     map[string]int
	byHost   map[string]int
	bytes    map[string]int64
	requests int
	problems []string
}

func newReplayer(c *cassette, n netModel) *replayer {
	return &replayer{c: c, net: n, seen: map[string]int{}, byHost: map[string]int{}, bytes: map[string]int64{}}
}

func (r *replayer) problem(format string, a ...any) error {
	err := fmt.Errorf("bench: "+format, a...)
	r.mu.Lock()
	r.problems = append(r.problems, err.Error())
	r.mu.Unlock()
	return err
}

func (r *replayer) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := readBody(req)
	if err != nil {
		return nil, err
	}
	// Parts are cut from the recorded whole.
	part := req.Header.Get("Range")
	whole := req
	if part != "" {
		whole = req.Clone(req.Context())
		whole.Header.Del("Range")
	}
	key := requestKey(whole, body)
	e := r.c.get(key)
	if e == nil {
		return nil, r.problem("request not in cassette: %s", key)
	}
	if r.only != nil && isArchive(req.URL.Path) {
		if o := r.only.get(key); o == nil || o.Omitted {
			e = &entry{Status: http.StatusOK, ContentLength: registry.MaxArchive + 1, Omitted: true}
		}
	}
	r.mu.Lock()
	r.requests++
	r.seen[key]++
	r.byHost[req.URL.Host]++
	r.mu.Unlock()
	if err := r.transfer(req.Context(), req.URL.Host, len(body)); err != nil {
		return nil, err
	}
	if err := sleepCtx(req.Context(), r.net.Latency); err != nil {
		return nil, err
	}
	b, err := r.open(req.Context(), key, e)
	if err != nil {
		return nil, r.problem("%s: %v", key, err)
	}
	b.host = req.URL.Host
	resp := e.response(req, b)
	if part != "" && b.f != nil && !e.Gzip {
		var from, to int64
		if _, err := fmt.Sscanf(part, "bytes=%d-%d", &from, &to); err != nil {
			return nil, r.problem("%s: range %q", key, part)
		}
		if _, err := b.f.Seek(from, io.SeekStart); err != nil {
			return nil, err
		}
		b.file = io.LimitReader(b.f, to-from+1)
		resp.StatusCode, resp.ContentLength = http.StatusPartialContent, to-from+1
		resp.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to, e.Wire))
	}
	return resp, nil
}

func isArchive(path string) bool {
	for _, ext := range []string{".tgz", ".tar.gz", ".crate", ".whl", ".zip"} {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	return false
}

// transfer waits until n more bytes have crossed the shared link.
func (r *replayer) transfer(ctx context.Context, host string, n int) error {
	if n == 0 || r.bytes == nil { // nothing to send, or recording
		return nil
	}
	r.mu.Lock()
	r.bytes[host] += int64(n)
	if r.net.Bandwidth <= 0 {
		r.mu.Unlock()
		return nil
	}
	if now := time.Now(); r.linkFree.Before(now) {
		r.linkFree = now
	}
	r.linkFree = r.linkFree.Add(time.Duration(float64(n) / r.net.Bandwidth * float64(time.Second)))
	until := r.linkFree
	r.mu.Unlock()
	return sleepCtx(ctx, time.Until(until))
}

func (r *replayer) open(ctx context.Context, key string, e *entry) (*pacedBody, error) {
	b := &pacedBody{r: r, ctx: ctx, key: key}
	if e.Omitted {
		return b, nil
	}
	f, err := os.Open(filepath.Join(r.c.dir, "bodies", e.Body))
	if err != nil {
		return nil, err
	}
	b.f, b.file = f, f
	return b, nil
}

// pacedBody streams a recorded body from disk at the link's speed.
type pacedBody struct {
	r         *replayer
	ctx       context.Context
	key, host string

	mu     sync.Mutex
	f      *os.File
	file   io.Reader // f, or a part of it
	buf    *[]byte
	off, n int
	closed bool
}

func (b *pacedBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, errors.New("bench: read after close")
	}
	if b.f == nil {
		return 0, b.r.problem("body over the download limit was read but not recorded: %s", b.key)
	}
	if b.off == b.n {
		if b.buf == nil {
			b.buf = chunks.Get().(*[]byte)
		}
		n, err := b.file.Read(*b.buf)
		if n == 0 {
			return 0, err
		}
		if err := b.r.transfer(b.ctx, b.host, n); err != nil {
			return 0, err
		}
		b.off, b.n = 0, n
	}
	n := copy(p, (*b.buf)[b.off:b.n])
	b.off += n
	return n, nil
}

func (b *pacedBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	if b.buf != nil {
		chunks.Put(b.buf)
		b.buf = nil
	}
	if b.f != nil {
		return b.f.Close()
	}
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type trafficStats struct {
	Requests    int              `json:"requests"`
	Duplicates  int              `json:"duplicate_requests"` // same method, URL and body as an earlier one
	ByHost      map[string]int   `json:"requests_by_host"`
	Bytes       int64            `json:"bytes"` // bodies on the wire, both ways
	BytesByHost map[string]int64 `json:"bytes_by_host"`
}

// stats is called once the run is over.
func (r *replayer) stats() trafficStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := trafficStats{Requests: r.requests, Duplicates: r.requests - len(r.seen), ByHost: r.byHost, BytesByHost: r.bytes}
	for _, n := range r.bytes {
		s.Bytes += n
	}
	sort.Strings(r.problems)
	return s
}
