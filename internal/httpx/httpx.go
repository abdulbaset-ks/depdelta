// Package httpx holds the small HTTP helpers shared by the API clients.
package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/version"
)

// ErrNotFound is returned for HTTP 404 responses.
var ErrNotFound = errors.New("not found")

// Client sends JSON requests with retries on rate limits and server errors.
type Client struct {
	HTTP    *http.Client
	Retries int
	// Backoff is the wait before the first retry; it doubles each time.
	Backoff time.Duration
}

// New returns a client with sensible timeouts.
func New() *Client {
	return &Client{HTTP: &http.Client{Timeout: 30 * time.Second}, Retries: 3, Backoff: 500 * time.Millisecond}
}

// ErrTooLarge is returned when a download exceeds its size limit.
var ErrTooLarge = errors.New("response too large")

// Do sends a request with an optional JSON body and decodes a JSON response
// into out.
func (c *Client) Do(ctx context.Context, method, url string, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	return c.send(ctx, method, url, payload, "application/json", func(resp *http.Response) error {
		if out == nil {
			return nil
		}
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return fmt.Errorf("%s %s: decoding response: %w", method, url, err)
		}
		return nil
	})
}

// Stream fetches url and passes the body to read as it arrives, so a large
// download is never held in memory. Reading more than limit bytes fails with
// ErrTooLarge. The client's own timeout, meant for short answers, does not
// apply: ctx must carry a deadline.
func (c *Client) Stream(ctx context.Context, url string, limit int64, read func(io.Reader) error) error {
	d, hc := *c, *c.HTTP
	hc.Timeout = 0
	d.HTTP = &hc
	return d.send(ctx, http.MethodGet, url, nil, "*/*", func(resp *http.Response) error {
		if resp.ContentLength > limit {
			return ErrTooLarge
		}
		return read(&limitedReader{resp.Body, limit})
	})
}

// ErrNoRange means that a server did not send the part of a file it was asked
// for.
var ErrNoRange = errors.New("the server does not send parts of the file")

// Range downloads bytes from to from+len(b) of a file of the given size into
// b. It returns the server's name for the version of the file (ETag).
func (c *Client) Range(ctx context.Context, url string, b []byte, from, size int64) (etag string, err error) {
	d, hc := *c, *c.HTTP
	hc.Timeout = 0
	d.HTTP = &hc
	part := fmt.Sprintf("bytes %d-%d/%d", from, from+int64(len(b))-1, size)
	header := http.Header{"Range": {fmt.Sprintf("bytes=%d-%d", from, from+int64(len(b))-1)}}
	err = d.sendWith(ctx, http.MethodGet, url, nil, "*/*", header, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusPartialContent || resp.Header.Get("Content-Range") != part || resp.Header.Get("Content-Encoding") != "" {
			return ErrNoRange
		}
		etag = resp.Header.Get("ETag")
		_, err := io.ReadFull(resp.Body, b)
		return err
	})
	return etag, err
}

// limitedReader fails with ErrTooLarge, from then on, once more than n bytes
// were read.
type limitedReader struct {
	r io.Reader
	n int64
}

func (l *limitedReader) Read(b []byte) (int, error) {
	if l.n < 0 {
		return 0, ErrTooLarge
	}
	// Ask for one byte more than allowed, to tell the end from too much.
	n, err := l.r.Read(b[:min(int64(len(b)), l.n+1)])
	if l.n -= int64(n); l.n < 0 {
		return n - 1, ErrTooLarge
	}
	return n, err
}

// send performs a request with retries and hands a 200 response to handle.
func (c *Client) send(ctx context.Context, method, url string, payload []byte, accept string, handle func(*http.Response) error) error {
	return c.sendWith(ctx, method, url, payload, accept, nil, handle)
}

// sendWith is send with more headers. When they ask for a part of a file, a
// 206 response is fine too.
func (c *Client) sendWith(ctx context.Context, method, url string, payload []byte, accept string, header http.Header, handle func(*http.Response) error) error {
	wait := c.Backoff
	for attempt := 0; ; attempt++ {
		var r io.Reader
		if payload != nil {
			r = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, url, r)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "depdelta/"+version.Version+" (+https://github.com/abdulbaset-ks/depdelta)")
		req.Header.Set("Accept", accept)
		for k, v := range header {
			req.Header[k] = v
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.HTTP.Do(req)
		retryable := err != nil
		if err == nil {
			retryable = resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
			if !retryable {
				defer resp.Body.Close()
				switch {
				case resp.StatusCode == http.StatusNotFound:
					return ErrNotFound
				case resp.StatusCode == http.StatusPartialContent && header.Get("Range") != "":
				case resp.StatusCode != http.StatusOK:
					msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
					return fmt.Errorf("%s %s: HTTP %d: %s", method, url, resp.StatusCode, bytes.TrimSpace(msg))
				}
				return handle(resp)
			}
			if s := resp.Header.Get("Retry-After"); s != "" {
				if secs, perr := strconv.Atoi(s); perr == nil && secs > 0 && secs <= 60 {
					wait = time.Duration(secs) * time.Second
				}
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			err = fmt.Errorf("%s %s: HTTP %d", method, url, resp.StatusCode)
		}
		if !retryable || attempt >= c.Retries || ctx.Err() != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		wait *= 2
	}
}
