package client

import (
	"context"
	"net/http"
	"net/url"

	"github.com/ropslabs/provenum/internal/server/api"
)

// ActionFilter selects actions; empty fields select all.
type ActionFilter struct {
	Status     string   // open (default), closed, all
	Priorities []string // P0 … P3
	Kinds      []string
	Host       string
}

// Actions returns the action queue.
func (c *Client) Actions(ctx context.Context, f ActionFilter) (api.ActionsResponse, error) {
	q := url.Values{}
	if f.Status != "" {
		q.Set("status", f.Status)
	}
	for _, p := range f.Priorities {
		q.Add("priority", p)
	}
	for _, k := range f.Kinds {
		q.Add("kind", k)
	}
	if f.Host != "" {
		q.Set("host", f.Host)
	}
	path := "/api/v1/actions"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var r api.ActionsResponse
	err := c.Do(ctx, http.MethodGet, path, nil, &r)
	return r, err
}

// Action returns one action with its targets, and with evidence the
// findings it is based on.
func (c *Client) Action(ctx context.Context, id string, evidence bool) (api.ActionDetail, error) {
	path := "/api/v1/actions/" + url.PathEscape(id)
	if evidence {
		path += "?evidence=true"
	}
	var r api.ActionDetail
	err := c.Do(ctx, http.MethodGet, path, nil, &r)
	return r, err
}
