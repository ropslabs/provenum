package collect

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

// fakeEngine serves the recorded Docker API responses from testdata/docker
// (see testdata/docker/SOURCE.md) on a unix socket.
type fakeEngine struct {
	mu       sync.Mutex // handlers run concurrently with the test goroutine
	socket   string
	requests []string
	version  string // overrides /version body
	failList bool
	gone     map[string]bool // container IDs answering 404 on inspect
	broken   map[string]bool // container IDs answering 500 on inspect
}

func startFakeEngine(t *testing.T) *fakeEngine {
	t.Helper()
	dir, err := os.MkdirTemp("", "eng") // short path: unix socket paths are limited to 108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	fe := &fakeEngine{socket: filepath.Join(dir, "docker.sock"), gone: map[string]bool{}, broken: map[string]bool{}}
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", fe.socket)
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("../../testdata/docker", name))
		if err != nil {
			t.Error(err)
		}
		return b
	}
	inspects := map[string][]byte{}
	for _, n := range []string{"demo-web-1", "provenum-fixture-ubuntu", "provenum-fixture-stopped"} {
		b := read("inspect_" + n + ".json")
		var id struct {
			ID string `json:"Id"`
		}
		_ = json.Unmarshal(b, &id)
		inspects[id.ID] = b
	}
	images := map[string][]byte{}
	for _, n := range []string{"debian_12-slim", "debian_12", "ubuntu_24.04"} {
		b := read("image_" + n + ".json")
		var id struct {
			ID string `json:"Id"`
		}
		_ = json.Unmarshal(b, &id)
		images[id.ID] = b
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		fe.mu.Lock()
		defer fe.mu.Unlock()
		if fe.version != "" {
			_, _ = w.Write([]byte(fe.version))
			return
		}
		_, _ = w.Write(read("version.json"))
	})
	mux.HandleFunc("GET /{api}/containers/json", func(w http.ResponseWriter, r *http.Request) {
		fe.mu.Lock()
		defer fe.mu.Unlock()
		fe.requests = append(fe.requests, r.URL.Path+"?"+r.URL.RawQuery)
		if fe.failList {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"boom"}`))
			return
		}
		_, _ = w.Write(read("containers_json.json"))
	})
	mux.HandleFunc("GET /{api}/containers/{id}/json", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fe.mu.Lock()
		defer fe.mu.Unlock()
		fe.requests = append(fe.requests, r.URL.Path)
		switch {
		case fe.gone[id]:
			w.WriteHeader(http.StatusNotFound)
		case fe.broken[id]:
			w.WriteHeader(http.StatusInternalServerError)
		case inspects[id] != nil:
			_, _ = w.Write(inspects[id])
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	mux.HandleFunc("GET /{api}/images/{id}/json", func(w http.ResponseWriter, r *http.Request) {
		if b := images[r.PathValue("id")]; b != nil {
			_, _ = w.Write(b)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return fe
}

func collectContainers(t *testing.T, fe *fakeEngine) ([]model.Container, []string, error) {
	t.Helper()
	run := &Run{}
	res, err := ContainersCollector{Runtime: "docker", Socket: fe.socket, Root: fstest.MapFS{}}.Collect(context.Background(), run)
	if err != nil {
		return nil, run.warnings(), err
	}
	var s model.Snapshot
	res.Apply(&s)
	return s.Containers, run.warnings(), nil
}

func TestContainersFromRecordedEngine(t *testing.T) {
	fe := startFakeEngine(t)
	cs, warns, err := collectContainers(t, fe)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 0 {
		t.Errorf("warnings: %v", warns)
	}
	if len(cs) != 3 {
		t.Fatalf("containers: %+v", cs)
	}
	by := map[string]model.Container{}
	for _, c := range cs {
		by[c.Name] = c
	}
	web := by["demo-web-1"]
	if web.Runtime != "docker" || web.State != "running" || web.PID == 0 || web.Image != "debian:12-slim" || !strings.HasPrefix(web.ImageID, "sha256:e67eeead736f") {
		t.Errorf("web: %+v", web)
	}
	if web.Compose == nil || web.Compose.Project != "demo" || web.Compose.Service != "web" || web.Compose.WorkingDir != "/srv/compose/demo" {
		t.Errorf("compose: %+v", web.Compose)
	}
	if web.StartedAt == nil || web.CreatedAt.IsZero() || len(web.RepoDigests) != 1 {
		t.Errorf("times/digests: %+v", web)
	}
	// Stopped containers keep image reference and digest (for image-based coverage later).
	stopped := by["provenum-fixture-stopped"]
	if stopped.State != "created" || stopped.PID != 0 || stopped.StartedAt != nil || stopped.Image != "debian:12" ||
		stopped.ImageID == "" || len(stopped.RepoDigests) != 1 || !strings.HasPrefix(stopped.RepoDigests[0], "debian@sha256:") {
		t.Errorf("stopped: %+v", stopped)
	}
	if by["provenum-fixture-ubuntu"].Compose != nil {
		t.Error("non-compose container has compose data")
	}
	// API version negotiation: daemon supports 1.40..1.56 -> preferred 1.41.
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if len(fe.requests) == 0 || !strings.HasPrefix(fe.requests[0], "/v1.41/containers/json?all=1") {
		t.Errorf("requests: %v", fe.requests)
	}
	// Environment variables are never decoded or emitted.
	b, err := json.Marshal(cs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "fixture-secret-must-not-appear") || strings.Contains(string(b), "PATH=") {
		t.Fatal("container environment leaked into the snapshot")
	}
}

func TestContainersInspectFailures(t *testing.T) {
	fe := startFakeEngine(t)
	ids := map[string]string{}
	b, _ := os.ReadFile("../../testdata/docker/containers_json.json")
	var list []engineListItem
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	for _, it := range list {
		ids[strings.TrimPrefix(it.Names[0], "/")] = it.ID
	}
	fe.mu.Lock()
	fe.gone[ids["provenum-fixture-stopped"]] = true // removed between list and inspect
	fe.broken[ids["demo-web-1"]] = true
	fe.mu.Unlock()
	cs, warns, err := collectContainers(t, fe)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 {
		t.Fatalf("got %+v", cs)
	}
	for _, c := range cs {
		if c.Name == "demo-web-1" && (c.State != "running" || c.Image != "debian:12-slim" || c.Compose != nil) {
			t.Errorf("fallback to list data: %+v", c)
		}
	}
	if len(warns) != 1 {
		t.Errorf("warnings: %v", warns)
	}

	fe.mu.Lock()
	fe.failList = true
	fe.mu.Unlock()
	if _, _, err := collectContainers(t, fe); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("list failure: %v", err)
	}
}

func TestContainersSocketMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "docker.sock")
	_, err := ContainersCollector{Runtime: "docker", Socket: missing, Root: fstest.MapFS{}}.Collect(context.Background(), &Run{})
	if !errors.Is(err, ErrSkipped) {
		t.Errorf("not installed must be skipped: %v", err)
	}
	installed := fstest.MapFS{"usr/bin/dockerd": {Data: []byte("elf")}}
	_, err = ContainersCollector{Runtime: "docker", Socket: missing, Root: installed}.Collect(context.Background(), &Run{})
	if err == nil || errors.Is(err, ErrSkipped) || !strings.Contains(err.Error(), "daemon running") {
		t.Errorf("installed but stopped must fail: %v", err)
	}
	podman := fstest.MapFS{"usr/bin/podman": {Data: []byte("elf")}}
	_, err = ContainersCollector{Runtime: "podman", Socket: missing, Root: podman}.Collect(context.Background(), &Run{})
	if err == nil || !strings.Contains(err.Error(), "podman.socket") {
		t.Errorf("podman without socket: %v", err)
	}
	if n := (ContainersCollector{Runtime: "podman"}).Name(); n != "containers.podman" {
		t.Errorf("name %q", n)
	}
}

func TestAPINegotiation(t *testing.T) {
	tests := []struct{ version, want string }{
		{`{"ApiVersion":"1.56","MinAPIVersion":"1.40"}`, "1.41"},
		{`{"ApiVersion":"1.41","MinAPIVersion":"1.24"}`, "1.41"}, // Podman compat
		{`{"ApiVersion":"1.60","MinAPIVersion":"1.44"}`, "1.44"}, // future daemon raised its minimum
		{`{"ApiVersion":"1.39","MinAPIVersion":"1.12"}`, "1.39"}, // old daemon
	}
	for _, tt := range tests {
		fe := startFakeEngine(t)
		fe.mu.Lock()
		fe.version = tt.version
		fe.mu.Unlock()
		c := NewEngineClient(fe.socket)
		if err := c.negotiate(context.Background()); err != nil {
			t.Fatal(err)
		}
		if c.api != tt.want {
			t.Errorf("%s: got %s, want %s", tt.version, c.api, tt.want)
		}
		c.Close()
	}
}

func TestContainersApplyMergesRuntimes(t *testing.T) {
	var s model.Snapshot
	(&ContainersResult{Runtime: "podman", Containers: []model.Container{{Name: "a", Runtime: "podman"}}}).Apply(&s)
	(&ContainersResult{Runtime: "docker", Containers: []model.Container{{Name: "z", Runtime: "docker"}, {Name: "b", Runtime: "docker"}}}).Apply(&s)
	got := []string{}
	for _, c := range s.Containers {
		got = append(got, c.Runtime+"/"+c.Name)
	}
	if strings.Join(got, ",") != "docker/b,docker/z,podman/a" {
		t.Errorf("order: %v", got)
	}
	var empty model.Snapshot
	(&ContainersResult{Runtime: "docker"}).Apply(&empty)
	if empty.Containers == nil {
		t.Error("successful empty run must yield [] (not omitted)")
	}
	if shortID("sha256:0123456789abcdef") != "0123456789ab" || shortID("abc") != "abc" {
		t.Error("shortID")
	}
}

func TestEngineResponseOverLimitFails(t *testing.T) {
	fe := startFakeEngine(t)
	c := NewEngineClient(fe.socket)
	defer c.Close()
	c.maxResponse = 20 // the /version body is longer
	err := c.negotiate(context.Background())
	if err == nil || !strings.Contains(err.Error(), "larger than 20 bytes") {
		t.Errorf("got %v, want a size error", err)
	}
}
