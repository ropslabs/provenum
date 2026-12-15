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

// ListHosts returns the active hosts, or the archived ones.
func (c *Client) ListHosts(ctx context.Context, archived bool) ([]api.HostInfo, error) {
	var out struct {
		Hosts []api.HostInfo `json:"hosts"`
	}
	path := "/api/v1/hosts"
	if archived {
		path += "?archived=true"
	}
	err := c.Do(ctx, http.MethodGet, path, nil, &out)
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

// ArchiveHost stops collecting a host; its inventory and journal stay.
func (c *Client) ArchiveHost(ctx context.Context, name string) (api.HostInfo, error) {
	var h api.HostInfo
	err := c.Do(ctx, http.MethodPost, "/api/v1/hosts/"+url.PathEscape(name)+"/archive", nil, &h)
	return h, err
}

// RestoreHost makes an archived host active again.
func (c *Client) RestoreHost(ctx context.Context, name string) (api.HostInfo, error) {
	var h api.HostInfo
	err := c.Do(ctx, http.MethodPost, "/api/v1/hosts/"+url.PathEscape(name)+"/restore", nil, &h)
	return h, err
}

// PurgeHost removes an archived host for good, journal included.
func (c *Client) PurgeHost(ctx context.Context, name string) (api.PurgeResult, error) {
	var p api.PurgeResult
	err := c.Do(ctx, http.MethodDelete, "/api/v1/hosts/"+url.PathEscape(name), nil, &p)
	return p, err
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

// JournalQuery selects journal entries; empty fields are not filtered.
type JournalQuery struct {
	Host  string
	Name  string
	Since string // RFC 3339 time or a duration such as 24h
	Limit int
}

// Journal returns inventory changes, newest first.
func (c *Client) Journal(ctx context.Context, q JournalQuery) ([]api.JournalInfo, error) {
	v := url.Values{}
	for k, s := range map[string]string{"host": q.Host, "name": q.Name, "since": q.Since} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	var out struct {
		Entries []api.JournalInfo `json:"entries"`
	}
	path := "/api/v1/journal"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}
	err := c.Do(ctx, http.MethodGet, path, nil, &out)
	return out.Entries, err
}

// Workloads returns the units and containers of a host.
func (c *Client) Workloads(ctx context.Context, host string) ([]api.WorkloadInfo, error) {
	var out struct {
		Workloads []api.WorkloadInfo `json:"workloads"`
	}
	err := c.Do(ctx, http.MethodGet, "/api/v1/hosts/"+url.PathEscape(host)+"/workloads", nil, &out)
	return out.Workloads, err
}

// Packages returns the packages of a host, or of one of its containers
// (name or ID prefix).
func (c *Client) Packages(ctx context.Context, host, container string) ([]api.PackageInfo, error) {
	path := "/api/v1/hosts/" + url.PathEscape(host) + "/packages"
	if container != "" {
		path += "?" + url.Values{"container": {container}}.Encode()
	}
	var out struct {
		Packages []api.PackageInfo `json:"packages"`
	}
	err := c.Do(ctx, http.MethodGet, path, nil, &out)
	return out.Packages, err
}

// Updates returns a host's pending updates (level 2 of its routine
// updates).
func (c *Client) Updates(ctx context.Context, host string) (api.UpdatesResponse, error) {
	var out api.UpdatesResponse
	err := c.Do(ctx, http.MethodGet, "/api/v1/hosts/"+url.PathEscape(host)+"/updates", nil, &out)
	return out, err
}

// IngestToken creates a new ingest token for an upload host; the host's
// previous ingest tokens stop working.
func (c *Client) IngestToken(ctx context.Context, host string) (api.CreateTokenResponse, error) {
	var out api.CreateTokenResponse
	err := c.Do(ctx, http.MethodPost, "/api/v1/hosts/"+url.PathEscape(host)+"/ingest-token", nil, &out)
	return out, err
}

// Containers returns the containers of the active hosts, or of one host.
func (c *Client) Containers(ctx context.Context, host string) ([]api.ContainerItem, error) {
	path := "/api/v1/containers"
	if host != "" {
		path += "?" + url.Values{"host": {host}}.Encode()
	}
	var out api.ContainersResponse
	err := c.Do(ctx, http.MethodGet, path, nil, &out)
	return out.Containers, err
}

// Container returns one container of a host (name or ID prefix) with its
// open findings per source package.
func (c *Client) Container(ctx context.Context, host, container string) (api.ContainerDetail, error) {
	var out api.ContainerDetail
	err := c.Do(ctx, http.MethodGet, "/api/v1/hosts/"+url.PathEscape(host)+"/containers/"+url.PathEscape(container), nil, &out)
	return out, err
}
