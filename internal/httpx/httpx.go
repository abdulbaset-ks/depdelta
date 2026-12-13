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

// Download fetches url and returns its body, failing with ErrTooLarge
// beyond limit bytes.
func (c *Client) Download(ctx context.Context, url string, limit int64) ([]byte, error) {
	var data []byte
	err := c.send(ctx, http.MethodGet, url, nil, "*/*", func(resp *http.Response) error {
		if resp.ContentLength > limit {
			return ErrTooLarge
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return fmt.Errorf("GET %s: %w", url, err)
		}
		if int64(len(b)) > limit {
			return ErrTooLarge
		}
		data = b
		return nil
	})
	return data, err
}

// send performs a request with retries and hands a 200 response to handle.
func (c *Client) send(ctx context.Context, method, url string, payload []byte, accept string, handle func(*http.Response) error) error {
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
