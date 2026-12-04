package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// Minimal Docker Engine API client over a unix socket, also used for
// Podman's Docker-compatible API. Only these endpoints are used:
//
//	GET /version                       (API version negotiation)
//	GET /v<api>/containers/json?all=1  (list)
//	GET /v<api>/containers/{id}/json   (inspect)
//	GET /v<api>/images/{id}/json       (repo digests)
//
// Reference: https://docs.docker.com/reference/api/engine/ (verified against
// Docker 29.8 / API 1.56, MinAPIVersion 1.40). We prefer API 1.41, supported
// by Docker >= 20.10 and Podman's compat API, and move up only when the
// daemon's minimum requires it. Responses are decoded into types holding only
// the fields we need: container environment variables are never decoded.
const (
	preferredAPIVersion = "1.41"
	maxResponseBytes    = 64 << 20
	inspectWorkers      = 8
)

// EngineClient talks to a Docker-compatible Engine API on a unix socket.
type EngineClient struct {
	socket      string
	http        *http.Client
	api         string
	maxResponse int64 // bytes per response; over it the request fails
}

// NewEngineClient returns a client for the unix socket at path.
func NewEngineClient(path string) *EngineClient {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
		MaxIdleConnsPerHost: inspectWorkers,
	}
	return &EngineClient{socket: path, http: &http.Client{Transport: tr}, maxResponse: maxResponseBytes}
}

// Close releases idle connections.
func (c *EngineClient) Close() { c.http.CloseIdleConnections() }

var errNotFound = errors.New("not found")

func (c *EngineClient) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://engine"+path, http.NoBody)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	// Over the limit the decoder gets an error, not a body cut short.
	body := newBoundedReader(resp.Body, "GET "+path+" response", c.maxResponse)
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("GET %s: %w", path, errNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(body).Decode(&e)
		return fmt.Errorf("GET %s: HTTP %d: %s", path, resp.StatusCode, e.Message)
	}
	if err := json.NewDecoder(body).Decode(out); err != nil {
		return fmt.Errorf("GET %s: decode: %w", path, err)
	}
	return nil
}

// negotiate picks the API version: the preferred one, raised to the
// daemon's minimum if necessary, never above the daemon's maximum.
func (c *EngineClient) negotiate(ctx context.Context) error {
	var v struct {
		APIVersion    string `json:"ApiVersion"`
		MinAPIVersion string `json:"MinAPIVersion"`
	}
	if err := c.get(ctx, "/version", &v); err != nil {
		return err
	}
	api := preferredAPIVersion
	if v.MinAPIVersion != "" && apiLess(api, v.MinAPIVersion) {
		api = v.MinAPIVersion
	}
	if v.APIVersion != "" && apiLess(v.APIVersion, api) {
		api = v.APIVersion
	}
	c.api = api
	return nil
}

func apiLess(a, b string) bool {
	pa, pb := apiParts(a), apiParts(b)
	if pa[0] != pb[0] {
		return pa[0] < pb[0]
	}
	return pa[1] < pb[1]
}

func apiParts(v string) [2]int {
	maj, minor, _ := strings.Cut(v, ".")
	a, _ := strconv.Atoi(maj)
	b, _ := strconv.Atoi(minor)
	return [2]int{a, b}
}

type engineListItem struct {
	ID      string   `json:"Id"`
	Names   []string `json:"Names"`
	Image   string   `json:"Image"`
	ImageID string   `json:"ImageID"`
	State   string   `json:"State"`
}

type engineInspect struct {
	ID      string `json:"Id"`
	Name    string `json:"Name"`
	Created string `json:"Created"`
	Image   string `json:"Image"`
	State   struct {
		Status    string `json:"Status"`
		Pid       int    `json:"Pid"`
		StartedAt string `json:"StartedAt"`
	} `json:"State"`
	Config struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
}

type engineImage struct {
	ID          string   `json:"Id"`
	RepoDigests []string `json:"RepoDigests"`
}

// Docker Compose labels (also set by podman-compose).
const (
	labelComposeProject     = "com.docker.compose.project"
	labelComposeService     = "com.docker.compose.service"
	labelComposeWorkingDir  = "com.docker.compose.project.working_dir"
	labelComposeConfigFiles = "com.docker.compose.project.config_files"
)

// ListContainers returns all containers (running or not) with image
// identity and compose labels.
func (c *EngineClient) ListContainers(ctx context.Context, runtime string, warnf func(string, ...any)) ([]model.Container, error) {
	if err := c.negotiate(ctx); err != nil {
		return nil, err
	}
	var list []engineListItem
	if err := c.get(ctx, "/v"+c.api+"/containers/json?all=1", &list); err != nil {
		return nil, err
	}

	out := make([]model.Container, len(list))
	keep := make([]bool, len(list))
	var wg sync.WaitGroup
	sem := make(chan struct{}, inspectWorkers)
	for i, item := range list {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			var in engineInspect
			err := c.get(ctx, "/v"+c.api+"/containers/"+url.PathEscape(item.ID)+"/json", &in)
			switch {
			case errors.Is(err, errNotFound):
				return // removed between list and inspect
			case err != nil:
				warnf("inspect of container %s failed, using list data only: %v", shortID(item.ID), err)
				out[i] = fromListItem(item, runtime)
			default:
				out[i] = fromInspect(in, runtime)
			}
			keep[i] = true
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}

	containers := make([]model.Container, 0, len(list))
	images := map[string]*engineImage{}
	for i := range out {
		if keep[i] {
			containers = append(containers, out[i])
			if out[i].ImageID != "" {
				images[out[i].ImageID] = nil
			}
		}
	}
	c.inspectImages(ctx, images, warnf)
	for i := range containers {
		if img := images[containers[i].ImageID]; img != nil && len(img.RepoDigests) > 0 {
			containers[i].RepoDigests = append([]string(nil), img.RepoDigests...)
			sort.Strings(containers[i].RepoDigests)
		}
	}
	sort.Slice(containers, func(i, j int) bool { return containers[i].Name < containers[j].Name })
	return containers, nil
}

func (c *EngineClient) inspectImages(ctx context.Context, images map[string]*engineImage, warnf func(string, ...any)) {
	ids := sortedKeys(images) // never range over the map while workers write to it
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, inspectWorkers)
	for _, id := range ids {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			var img engineImage
			if err := c.get(ctx, "/v"+c.api+"/images/"+url.PathEscape(id)+"/json", &img); err != nil {
				warnf("inspect of image %s failed, repo digests missing: %v", shortID(id), err)
				return
			}
			mu.Lock()
			images[id] = &img
			mu.Unlock()
		})
	}
	wg.Wait()
}

func fromListItem(it engineListItem, runtime string) model.Container {
	name := ""
	if len(it.Names) > 0 {
		name = strings.TrimPrefix(it.Names[0], "/")
	}
	return model.Container{ID: it.ID, Name: name, Runtime: runtime, Image: it.Image, ImageID: it.ImageID, State: it.State}
}

func fromInspect(in engineInspect, runtime string) model.Container {
	ct := model.Container{
		ID:      in.ID,
		Name:    strings.TrimPrefix(in.Name, "/"),
		Runtime: runtime,
		Image:   in.Config.Image,
		ImageID: in.Image,
		State:   in.State.Status,
	}
	if in.State.Status == "running" || in.State.Status == "paused" {
		ct.PID = in.State.Pid
	}
	if t, err := time.Parse(time.RFC3339Nano, in.Created); err == nil {
		ct.CreatedAt = t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, in.State.StartedAt); err == nil && t.Year() > 1 {
		t = t.UTC()
		ct.StartedAt = &t
	}
	if l := in.Config.Labels; l[labelComposeProject] != "" {
		ct.Compose = &model.Compose{
			Project:     l[labelComposeProject],
			Service:     l[labelComposeService],
			WorkingDir:  l[labelComposeWorkingDir],
			ConfigFiles: l[labelComposeConfigFiles],
		}
	}
	return ct
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// Runtime installation markers, used to tell "not installed" (skipped) from
// "installed but its socket is unavailable" (failed: we cannot see its
// containers, which must never look like "no containers").
var runtimeMarkers = map[string][]string{
	"docker": {
		"/usr/bin/dockerd", "/usr/sbin/dockerd", "/usr/local/bin/dockerd",
		"/usr/lib/systemd/system/docker.service", "/lib/systemd/system/docker.service",
		"/etc/systemd/system/docker.service",
	},
	"podman": {"/usr/bin/podman", "/usr/local/bin/podman"},
}

var runtimeSocketHints = map[string]string{
	"docker": "is the Docker daemon running?",
	"podman": "enable podman.socket (systemctl enable --now podman.socket) so Provenum can list Podman containers",
}

// ContainersCollector lists containers of one runtime (docker or podman).
type ContainersCollector struct {
	Runtime string
	Socket  string
	Root    fs.FS
}

// Name implements Collector.
func (c ContainersCollector) Name() string { return "containers." + c.Runtime }

// Deps implements Collector.
func (ContainersCollector) Deps() []string { return nil }

// Collect implements Collector.
func (c ContainersCollector) Collect(ctx context.Context, run *Run) (Result, error) {
	if _, err := os.Stat(c.Socket); err != nil {
		if c.installed() {
			return nil, fmt.Errorf("%s is installed but its API socket %s is not available (%s): %w", c.Runtime, c.Socket, runtimeSocketHints[c.Runtime], err)
		}
		return nil, Skipped("%s is not installed (no socket at %s)", c.Runtime, c.Socket)
	}
	client := NewEngineClient(c.Socket)
	defer client.Close()
	cs, err := client.ListContainers(ctx, c.Runtime, run.Warnf)
	if err != nil {
		return nil, err
	}
	return &ContainersResult{Runtime: c.Runtime, Containers: cs}, nil
}

func (c ContainersCollector) installed() bool {
	for _, p := range runtimeMarkers[c.Runtime] {
		if rootfs.Exists(c.Root, p) {
			return true
		}
	}
	return false
}

// ContainersResult holds the containers of one runtime.
type ContainersResult struct {
	Runtime    string
	Containers []model.Container
}

// Apply implements Result.
func (r *ContainersResult) Apply(s *model.Snapshot) {
	if s.Containers == nil {
		s.Containers = []model.Container{}
	}
	s.Containers = append(s.Containers, r.Containers...)
	sort.SliceStable(s.Containers, func(i, j int) bool {
		if s.Containers[i].Runtime != s.Containers[j].Runtime {
			return s.Containers[i].Runtime < s.Containers[j].Runtime
		}
		return s.Containers[i].Name < s.Containers[j].Name
	})
}
