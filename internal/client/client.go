package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

// Client calls the Provenum API with a bearer token.
type Client struct {
	base        *url.URL
	token       string
	http        *http.Client
	maxResponse int64
}

// ErrNoToken means neither PROVENUM_TOKEN nor cli.yaml provides a token.
var ErrNoToken = errors.New("no API token: run `provenum login` or set PROVENUM_TOKEN")

// New returns a client for c. Plain HTTP is accepted only for a loopback
// server: anywhere else the token would cross the network unencrypted.
func New(c Config) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(c.Server, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("server %q: want http(s)://host[:port]", c.Server)
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, fmt.Errorf("server %s: plain HTTP is only allowed to a loopback address; use https://", c.Server)
	}
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file %s: no PEM certificates", c.CAFile)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &Client{base: u, token: c.Token, http: &http.Client{Transport: tr, Timeout: 60 * time.Second}, maxResponse: maxResponse}, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// Server returns the server URL.
func (c *Client) Server() string { return c.base.String() }

// APIError is an error answer from the server.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("server: %s (HTTP %d)", e.Message, e.Status)
}

// maxResponse bounds what the client reads from the server.
const maxResponse = 64 << 20

// Do sends in (if not nil) as JSON and decodes the answer into out (if not
// nil). A non-2xx answer is an *APIError.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	if c.token == "" {
		return ErrNoToken
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base.String()+path, body)
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach the server at %s: %w", c.base, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponse+1))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if int64(len(raw)) > c.maxResponse {
		return fmt.Errorf("read response: larger than %d bytes", c.maxResponse)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return apiError(resp.StatusCode, raw)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// WhoAmI is the answer of GET /api/v1/whoami.
type WhoAmI struct {
	Token struct {
		ID     string   `json:"id"`
		Name   string   `json:"name"`
		Kind   string   `json:"kind"`
		Scopes []string `json:"scopes"`
		Hint   string   `json:"hint"`
	} `json:"token"`
	User *struct {
		Name  string `json:"name"`
		Admin bool   `json:"admin"`
	} `json:"user,omitempty"`
}

// WhoAmI asks the server who the token belongs to.
func (c *Client) WhoAmI(ctx context.Context) (WhoAmI, error) {
	var w WhoAmI
	err := c.Do(ctx, http.MethodGet, "/api/v1/whoami", nil, &w)
	return w, err
}

func apiError(status int, raw []byte) *APIError {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &e) != nil || e.Error == "" {
		e.Error = strings.TrimSpace(string(raw))
		if len(e.Error) > 200 {
			e.Error = e.Error[:200] + "…"
		}
	}
	return &APIError{Status: status, Message: e.Error}
}

// streamTimeout bounds a large transfer such as an offline bundle.
const streamTimeout = 30 * time.Minute

// stream sends body (if not nil) as contentType and returns the response of
// a 2xx answer; the caller closes its body. A non-2xx answer is an
// *APIError.
func (c *Client) stream(ctx context.Context, method, path, contentType string, body io.Reader) (*http.Response, error) {
	if c.token == "" {
		return nil, ErrNoToken
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base.String()+path, body)
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	hc := *c.http
	hc.Timeout = streamTimeout
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the server at %s: %w", c.base, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		return nil, apiError(resp.StatusCode, raw)
	}
	return resp, nil
}
