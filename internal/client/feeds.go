package client

import (
	"context"
	"net/http"

	"github.com/ropslabs/provenum/internal/server/api"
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
