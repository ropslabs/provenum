package client

import (
	"context"
	"net/http"
	"strconv"

	"github.com/ropslabs/provenum/internal/server/api"
)

// Watchlist returns the operator's watchlist with where each entry's open
// findings stand.
func (c *Client) Watchlist(ctx context.Context) (api.WatchlistResponse, error) {
	var r api.WatchlistResponse
	err := c.Do(ctx, http.MethodGet, "/api/v1/watchlist/entries", nil, &r)
	return r, err
}

// AddWatch puts a CVE, package or image pattern on the watchlist.
func (c *Client) AddWatch(ctx context.Context, kind, value string) (api.WatchEntryInfo, error) {
	var r api.WatchEntryInfo
	err := c.Do(ctx, http.MethodPost, "/api/v1/watchlist/entries", api.WatchRequest{Kind: kind, Value: value}, &r)
	return r, err
}

// RemoveWatch removes a watchlist entry.
func (c *Client) RemoveWatch(ctx context.Context, id int64) (api.WatchEntryInfo, error) {
	var r api.WatchEntryInfo
	err := c.Do(ctx, http.MethodDelete, "/api/v1/watchlist/entries/"+strconv.FormatInt(id, 10), nil, &r)
	return r, err
}
