package client

import (
	"context"
	"net/http"
	"net/url"

	"github.com/ropslabs/provenum/internal/server/api"
)

// Tokens lists the server's API tokens, without their secrets (admin
// scope).
func (c *Client) Tokens(ctx context.Context) ([]api.TokenInfo, error) {
	var r struct {
		Tokens []api.TokenInfo `json:"tokens"`
	}
	err := c.Do(ctx, http.MethodGet, "/api/v1/tokens", nil, &r)
	return r.Tokens, err
}

// RevokeToken revokes the token with this ID (admin scope).
func (c *Client) RevokeToken(ctx context.Context, id string) error {
	return c.Do(ctx, http.MethodDelete, "/api/v1/tokens/"+url.PathEscape(id), nil, nil)
}
