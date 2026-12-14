package client

import (
	"context"
	"net/http"
	"net/url"

	"github.com/ropslabs/provenum/internal/server/api"
)

// Where searches where a package, image, unit or process runs, or how a
// CVE stands on every host and container.
func (c *Client) Where(ctx context.Context, query string) (api.WhereResponse, error) {
	var r api.WhereResponse
	err := c.Do(ctx, http.MethodGet, "/api/v1/where?q="+url.QueryEscape(query), nil, &r)
	return r, err
}
