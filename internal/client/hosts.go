package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/ropslabs/provenum/internal/server/api"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
	"github.com/ropslabs/provenum/internal/server/scan"
)

// ListHosts returns all hosts.
func (c *Client) ListHosts(ctx context.Context) ([]api.HostInfo, error) {
	var out struct {
		Hosts []api.HostInfo `json:"hosts"`
	}
	err := c.Do(ctx, http.MethodGet, "/api/v1/hosts", nil, &out)
	return out.Hosts, err
}

// GetHost returns one host.
func (c *Client) GetHost(ctx context.Context, name string) (api.HostInfo, error) {
	var h api.HostInfo
	err := c.Do(ctx, http.MethodGet, "/api/v1/hosts/"+url.PathEscape(name), nil, &h)
	return h, err
}

// CreateHost adds a host; the server scans its keys.
func (c *Client) CreateHost(ctx context.Context, req api.HostRequest) (api.HostInfo, error) {
	var h api.HostInfo
	err := c.Do(ctx, http.MethodPost, "/api/v1/hosts", req, &h)
	return h, err
}

// DeleteHost removes a host.
func (c *Client) DeleteHost(ctx context.Context, name string) error {
	return c.Do(ctx, http.MethodDelete, "/api/v1/hosts/"+url.PathEscape(name), nil, nil)
}

// Keyscan asks the server to fetch the keys the host offers now.
func (c *Client) Keyscan(ctx context.Context, name string) (api.HostInfo, error) {
	var h api.HostInfo
	err := c.Do(ctx, http.MethodPost, "/api/v1/hosts/"+url.PathEscape(name)+"/keyscan", nil, &h)
	return h, err
}

// ConfirmHostKey trusts the host key with fingerprint fp.
func (c *Client) ConfirmHostKey(ctx context.Context, name, fp string) (api.HostInfo, error) {
	var h api.HostInfo
	err := c.Do(ctx, http.MethodPost, "/api/v1/hosts/"+url.PathEscape(name)+"/host-key", map[string]string{"fingerprint": fp}, &h)
	return h, err
}

// ImportHosts creates or updates many hosts at once (no key scans).
func (c *Client) ImportHosts(ctx context.Context, hosts []api.HostRequest) ([]api.ImportResult, error) {
	var out struct {
		Hosts []api.ImportResult `json:"hosts"`
	}
	err := c.Do(ctx, http.MethodPost, "/api/v1/hosts/import", map[string]any{"hosts": hosts}, &out)
	return out.Hosts, err
}

// KnownHosts checks offered host keys against known_hosts files, with
// OpenSSH's rules (hashed names, patterns, ports, @revoked).
type KnownHosts struct{ check gossh.HostKeyCallback }

// LoadKnownHosts reads known_hosts files.
func LoadKnownHosts(files ...string) (*KnownHosts, error) {
	cb, err := knownhosts.New(files...)
	if err != nil {
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	return &KnownHosts{check: cb}, nil
}

// ErrKnownHostsConflict means known_hosts lists the host with other keys than
// it offers: a key change or another machine. Nothing is confirmed.
var ErrKnownHostsConflict = errors.New("known_hosts lists other keys for this host")

// Match returns the fingerprint of the best offered key that known_hosts
// lists for the host's address or name. It returns "" when known_hosts does
// not know the host, ErrKnownHostsConflict when it lists only other keys,
// and an error for a revoked key.
func (k *KnownHosts) Match(h api.HostInfo) (string, error) {
	names := []string{net.JoinHostPort(h.Address, strconv.Itoa(h.Port))}
	if h.Name != h.Address {
		names = append(names, net.JoinHostPort(h.Name, strconv.Itoa(h.Port)))
	}
	remote := &net.TCPAddr{IP: net.IPv4zero, Port: h.Port} // only used when no name is given
	conflict := false
	for _, offered := range h.OfferedKeys {
		key, err := sshprov.ParseKey(offered.Key)
		if err != nil {
			continue
		}
		for _, n := range names {
			err := k.check(n, remote, key)
			var keyErr *knownhosts.KeyError
			var revoked *knownhosts.RevokedError
			switch {
			case err == nil:
				return offered.Fingerprint, nil
			case errors.As(err, &revoked):
				return "", fmt.Errorf("known_hosts marks %s of %s as revoked", offered.Fingerprint, h.Name)
			case errors.As(err, &keyErr) && len(keyErr.Want) > 0:
				conflict = true
			case errors.As(err, &keyErr):
			default:
				return "", fmt.Errorf("known_hosts: %w", err)
			}
		}
	}
	if conflict {
		return "", fmt.Errorf("%s: %w", h.Name, ErrKnownHostsConflict)
	}
	return "", nil
}

// StartScan starts a scan of the named hosts (all if none).
func (c *Client) StartScan(ctx context.Context, hosts []string) (scan.Job, error) {
	var j scan.Job
	if hosts == nil {
		hosts = []string{}
	}
	err := c.Do(ctx, http.MethodPost, "/api/v1/scans", map[string]any{"hosts": hosts}, &j)
	return j, err
}

// Scan returns the state of a scan job.
func (c *Client) Scan(ctx context.Context, id string) (scan.Job, error) {
	var j scan.Job
	err := c.Do(ctx, http.MethodGet, "/api/v1/scans/"+url.PathEscape(id), nil, &j)
	return j, err
}
