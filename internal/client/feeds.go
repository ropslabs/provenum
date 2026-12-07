package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/feeds"
)

// Feeds returns every feed's freshness.
func (c *Client) Feeds(ctx context.Context) (api.FeedsResponse, error) {
	var r api.FeedsResponse
	err := c.Do(ctx, http.MethodGet, "/api/v1/feeds", nil, &r)
	return r, err
}

// SyncFeeds starts a sync of the named feeds (all if none).
func (c *Client) SyncFeeds(ctx context.Context, req api.FeedSyncRequest) (api.FeedSyncResponse, error) {
	var r api.FeedSyncResponse
	if req.Feeds == nil {
		req.Feeds = []string{}
	}
	err := c.Do(ctx, http.MethodPost, "/api/v1/feeds/sync", req, &r)
	return r, err
}

// maxBundle bounds a downloaded offline bundle.
const maxBundle = 16 << 30

// ExportFeeds writes the server's offline bundle to w.
func (c *Client) ExportFeeds(ctx context.Context, w io.Writer) error {
	resp, err := c.stream(ctx, http.MethodGet, "/api/v1/feeds/export", "", nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	n, err := io.Copy(w, io.LimitReader(resp.Body, maxBundle+1))
	if err != nil {
		return fmt.Errorf("download bundle: %w", err)
	}
	if n > maxBundle {
		return fmt.Errorf("download bundle: larger than %d bytes", int64(maxBundle))
	}
	return nil
}

// ImportFeeds uploads an offline bundle. With force, a feed that fails only
// a plausibility rule is accepted (audited).
func (c *Client) ImportFeeds(ctx context.Context, bundle io.Reader, force bool) (feeds.BundleResult, error) {
	path := "/api/v1/feeds/import"
	if force {
		path += "?force=true"
	}
	var r feeds.BundleResult
	resp, err := c.stream(ctx, http.MethodPost, path, "application/x-tar", bundle)
	if err != nil {
		return r, err
	}
	defer func() { _ = resp.Body.Close() }()
	if err := json.NewDecoder(io.LimitReader(resp.Body, c.maxResponse)).Decode(&r); err != nil {
		return r, fmt.Errorf("decode response: %w", err)
	}
	return r, nil
}
