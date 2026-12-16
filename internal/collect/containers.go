package collect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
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
// the fields we need: container environment variables are never decoded; of
// an image's configuration only the allowlisted version variables and
// labels are kept (model.ImageVersionEnv, model.ImageVersionLabels), every
// other entry is skipped while decoding.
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
	Config      struct {
		Env    versionEnv    `json:"Env"`
		Labels versionLabels `json:"Labels"`
	} `json:"Config"`
}

// meta returns the image's version declarations, variables first.
func (img *engineImage) meta() []model.ImageMeta {
	out := slices.Concat([]model.ImageMeta(img.Config.Env), []model.ImageMeta(img.Config.Labels))
	slices.SortStableFunc(out, func(a, b model.ImageMeta) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Key, b.Key))
	})
	return slices.CompactFunc(out, func(a, b model.ImageMeta) bool { return a.Kind == b.Kind && a.Key == b.Key })
}

// versionEnv decodes an image's environment ("KEY=value" strings), keeping
// only the allowlisted version variables with a value that looks like a
// version. Every other entry is skipped while decoding: it is never stored,
// logged or put into the snapshot.
type versionEnv []model.ImageMeta

// UnmarshalJSON implements json.Unmarshaler.
func (e *versionEnv) UnmarshalJSON(b []byte) error {
	allowed := model.ImageVersionEnv()
	return decodeList(b, func(s string) {
		k, v, ok := strings.Cut(s, "=")
		if ok && slices.Contains(allowed, k) && versionValueRE.MatchString(v) {
			*e = append(*e, model.ImageMeta{Kind: model.ImageMetaEnv, Key: k, Value: v})
		}
	})
}

// versionLabels decodes an image's labels, keeping only the allowlisted
// ones.
type versionLabels []model.ImageMeta

// UnmarshalJSON implements json.Unmarshaler.
func (l *versionLabels) UnmarshalJSON(b []byte) error {
	allowed := model.ImageVersionLabels()
	return decodeObject(b, func(k, v string) {
		if !slices.Contains(allowed, k) {
			return
		}
		ok := labelValueRE.MatchString(v)
		if k == labelOCIVersion {
			ok = versionValueRE.MatchString(v)
		}
		if ok {
			*l = append(*l, model.ImageMeta{Kind: model.ImageMetaLabel, Key: k, Value: v})
		}
	})
}

const labelOCIVersion = "org.opencontainers.image.version"

var (
	// A version as official images write it: 8.3.11, jdk-21.0.5+11,
	// 1:11.4.4+maria~ubu2404, 17.2-1.pgdg120+1, 27.0.0-alpha.0.3.0.
	versionValueRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~:_-]{0,63}$`)
	// A title or reference name: printable ASCII.
	labelValueRE = regexp.MustCompile(`^[ -~]{1,128}$`)
)

// decodeList calls fn for each string of a JSON list (null is empty);
// other values are skipped.
func decodeList(b []byte, fn func(string)) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode list: %w", err)
	}
	if tok == nil {
		return nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return errors.New("decode list: not a list")
	}
	for dec.More() {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("decode list: %w", err)
		}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			fn(s)
		}
	}
	return nil
}

// decodeObject calls fn for each string member of a JSON object (null is
// empty); other values are skipped.
func decodeObject(b []byte, fn func(k, v string)) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode object: %w", err)
	}
	if tok == nil {
		return nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("decode object: not an object")
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("decode object: %w", err)
		}
		k, _ := tok.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("decode object: %w", err)
		}
		var v string
		if json.Unmarshal(raw, &v) == nil {
			fn(k, v)
		}
	}
	return nil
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
		img := images[containers[i].ImageID]
		if img == nil {
			continue
		}
		if len(img.RepoDigests) > 0 {
			containers[i].RepoDigests = append([]string(nil), img.RepoDigests...)
			sort.Strings(containers[i].RepoDigests)
		}
		if meta := img.meta(); len(meta) > 0 {
			containers[i].ImageMeta = meta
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
				warnf("inspect of image %s failed, repo digests and declared versions missing: %v", shortID(id), err)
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
