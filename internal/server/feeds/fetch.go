package feeds

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/ropslabs/provenum/internal/server/store"
)

// maxRedirects bounds the redirects of one request (ADR 0011).
const maxRedirects = 5

func defaultTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: time.Minute,
		IdleConnTimeout:       90 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

// checkRedirect follows at most maxRedirects redirects, and only to https.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("more than %d redirects", maxRedirects)
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("redirect to %s refused: https only", req.URL.Redacted())
	}
	return nil
}

// ErrTooLarge means a feed exceeded a size limit.
var ErrTooLarge = errors.New("size limit exceeded")

type download struct {
	notModified bool
	path        string // temporary file with the bytes as transferred
	sha256      string
	size        int64
	encoding    string // "" or "gzip"
	etag        string
	modified    time.Time
}

// download fetches src into a temporary file in the feed directory. It
// sends a conditional request when data from the source is already there.
func (s *Service) download(ctx context.Context, src Source, prev store.FeedState) (download, error) {
	ctx, cancel := context.WithTimeout(ctx, src.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return download{}, fmt.Errorf("fetch: %w", err)
	}
	req.Header.Set("User-Agent", s.ua)
	// Asking for gzip explicitly keeps the transport from decompressing on
	// its own: the download limit applies to the bytes transferred, the
	// size limit to the decompressed data.
	req.Header.Set("Accept-Encoding", "gzip")
	if prev.Gen > 0 {
		if prev.ETag != "" {
			req.Header.Set("If-None-Match", prev.ETag)
		}
		if !prev.SourceModified.IsZero() {
			req.Header.Set("If-Modified-Since", prev.SourceModified.UTC().Format(http.TimeFormat))
		}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return download{}, fmt.Errorf("fetch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		return download{notModified: true}, nil
	default:
		return download{}, fmt.Errorf("fetch: HTTP %d", resp.StatusCode)
	}
	dl := download{etag: limitText(resp.Header.Get("ETag"), 200)}
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if t, err := http.ParseTime(lm); err == nil {
			dl.modified = t.UTC()
		}
	}
	switch enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))); enc {
	case "", "identity":
	case "gzip":
		dl.encoding = "gzip"
	default:
		return download{}, fmt.Errorf("fetch: unsupported Content-Encoding %q", limitText(enc, 40))
	}
	if resp.ContentLength > src.MaxDownload {
		return download{}, fmt.Errorf("fetch: %d bytes announced: %w (%d bytes)", resp.ContentLength, ErrTooLarge, src.MaxDownload)
	}

	f, err := os.CreateTemp(s.o.Dir, src.Name+".*.download")
	if err != nil {
		return download{}, fmt.Errorf("fetch: %w", err)
	}
	dl.path = f.Name()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), capReader(resp.Body, src.MaxDownload, "download"))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dl.path)
		return download{}, fmt.Errorf("fetch: %w", err)
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		_ = os.Remove(dl.path)
		return download{}, fmt.Errorf("fetch: got %d of %d bytes", n, resp.ContentLength)
	}
	dl.size = n
	dl.sha256 = hex.EncodeToString(h.Sum(nil))
	return dl, nil
}

// xzDictCap bounds the dictionary an xz payload may declare, and so the
// memory its decompression takes: Canonical's tarball declared 64 MiB on
// 2026-12-18 (xz -9).
const xzDictCap = 128 << 20

// decode undoes the transfer encoding and, for gzip or xz payloads, the
// payload's compression; the result fails with ErrTooLarge beyond maxSize.
func decode(r io.Reader, encoding string, src Source) (io.Reader, error) {
	if encoding == "gzip" {
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("decompress: %w", err)
		}
		r = zr
	}
	switch {
	case src.Gzipped:
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("decompress: %w", err)
		}
		r = zr
	case src.XZ:
		zr, err := xz.ReaderConfig{DictCap: xzDictCap}.NewReader(bufio.NewReaderSize(r, 1<<20))
		if err != nil {
			return nil, fmt.Errorf("decompress xz: %w", err)
		}
		r = zr
	}
	return capReader(r, src.MaxSize, "size"), nil
}

// capReader returns r's data and fails with ErrTooLarge once more than max
// bytes have been read, instead of truncating silently.
func capReader(r io.Reader, max int64, what string) io.Reader {
	return &capped{r: r, left: max, max: max, what: what}
}

type capped struct {
	r    io.Reader
	left int64
	max  int64
	what string
}

func (c *capped) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, fmt.Errorf("%s: %w (%d bytes)", c.what, ErrTooLarge, c.max)
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return n - int(-c.left), fmt.Errorf("%s: %w (%d bytes)", c.what, ErrTooLarge, c.max)
	}
	return n, err //nolint:wrapcheck // io.EOF must reach the caller unwrapped
}
