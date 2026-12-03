package collect

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

func TestContainerPkgs(t *testing.T) {
	roots := map[int]fs.FS{
		101: openFixtureRoot(t, "debian-12"),
		102: openFixtureRoot(t, "ubuntu-24.04"),
		103: fstest.MapFS{"etc/os-release": {Data: []byte("ID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME=\"Alpine Linux v3.20\"\n")}},
		104: fstest.MapFS{"bin/app": {Data: []byte("static binary")}}, // scratch image
		105: fstest.MapFS{ // distroless: status.d, no .list files
			"etc/os-release":                   {Data: []byte("ID=debian\nVERSION_ID=12\n")},
			"var/lib/dpkg/status.d/base-files": {Data: []byte("Package: base-files\nVersion: 12.4+deb12u5\nArchitecture: amd64\n")},
		},
		106: fstest.MapFS{"etc/os-release": {Data: []byte("ID=debian\n")}, "var/lib/dpkg/status": {Data: []byte(" corrupt\n")}},
		107: fstest.MapFS{"etc/os-release": {Data: []byte("ID=ubuntu\n")}},
	}
	open := func(pid int) (fs.FS, io.Closer, error) {
		if r, ok := roots[pid]; ok {
			return r, nopCloser{}, nil
		}
		return nil, nil, errors.New("open /proc/999/root: permission denied")
	}
	docker := &ContainersResult{Runtime: "docker", Containers: []model.Container{
		{ID: "deb", PID: 101}, {ID: "ubu", PID: 102}, {ID: "alpine", PID: 103}, {ID: "scratch", PID: 104},
		{ID: "distroless", PID: 105}, {ID: "corrupt", PID: 106}, {ID: "nodpkg", PID: 107},
		{ID: "stopped", PID: 0}, {ID: "denied", PID: 999},
	}}
	run := &Run{results: map[string]Result{"containers.docker": docker}}
	res, err := ContainerPkgsCollector{OpenRoot: open}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	r := as[*ContainerPkgsResult](t, res)
	want := map[string]model.CollectorStatus{
		"deb": model.StatusOK, "ubu": model.StatusOK, "distroless": model.StatusOK,
		"alpine": model.StatusUnsupported, "scratch": model.StatusUnsupported, "nodpkg": model.StatusUnsupported,
		"corrupt": model.StatusFailed, "denied": model.StatusFailed, "stopped": model.StatusSkipped,
	}
	for id, st := range want {
		inv := r.Inventories[id]
		if inv == nil || inv.Status != st {
			t.Errorf("%s: %+v, want %s", id, inv, st)
			continue
		}
		if st != model.StatusOK && inv.Error == "" {
			t.Errorf("%s: missing error", id)
		}
	}
	if n := len(r.Inventories["deb"].Packages); n != 133 {
		t.Errorf("debian container packages: %d", n)
	}
	if r.Inventories["ubu"].OS.VersionCodename != "noble" {
		t.Errorf("ubuntu os: %+v", r.Inventories["ubu"].OS)
	}
	// Unsupported distro: OS is recorded, packages are not guessed.
	if a := r.Inventories["alpine"]; a.OS == nil || a.OS.ID != "alpine" || a.Packages != nil {
		t.Errorf("alpine: %+v", a)
	}
	if _, ok := r.Indexes["deb"]; !ok {
		t.Error("index for debian container missing")
	}
	if _, ok := r.Indexes["distroless"]; ok {
		t.Error("distroless has no .list files, no index expected")
	}
	if o, _ := r.Indexes["ubu"].Owner("/usr/sbin/nginx"); o != "nginx:amd64" {
		t.Errorf("container index: %q", o)
	}
	if w := run.warnings(); len(w) != 1 {
		t.Errorf("warnings: %v", w)
	}

	s := model.Snapshot{Containers: []model.Container{{ID: "deb"}, {ID: "unknown"}}}
	r.Apply(&s)
	if s.Containers[0].Inventory == nil || s.Containers[1].Inventory != nil {
		t.Errorf("apply: %+v", s.Containers)
	}
}

func TestContainerPkgsWithoutRuntime(t *testing.T) {
	_, err := ContainerPkgsCollector{}.Collect(context.Background(), &Run{})
	if !errors.Is(err, ErrSkipped) {
		t.Fatalf("got %v", err)
	}
	// One runtime ok with zero containers -> ok, empty.
	run := &Run{results: map[string]Result{"containers.podman": &ContainersResult{Runtime: "podman"}}}
	res, err := ContainerPkgsCollector{}.Collect(context.Background(), run)
	if err != nil || len(as[*ContainerPkgsResult](t, res).Inventories) != 0 {
		t.Fatalf("got %v %v", res, err)
	}
}

func TestOpenProcRoot(t *testing.T) {
	proc := t.TempDir()
	root := filepath.Join(proc, "42", "root")
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("ID=debian\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fsys, closer, err := OpenProcRoot(proc)(42)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closer.Close() }()
	if o, err := ReadOSRelease(fsys); err != nil || o.ID != "debian" {
		t.Fatalf("got %+v %v", o, err)
	}
	if _, _, err := OpenProcRoot(proc)(43); err == nil {
		t.Error("missing pid must fail")
	}
}

// countingFS counts opens of the dpkg status file; Stat, ReadDir and ReadLink
// are promoted from MapFS and do not go through Open.
type countingFS struct {
	fstest.MapFS
	opens *atomic.Int32
}

func (c countingFS) Open(name string) (fs.File, error) {
	if name == "var/lib/dpkg/status" {
		c.opens.Add(1)
	}
	return c.MapFS.Open(name)
}

func TestContainerPkgsDeduplicatesPerImageAndStatus(t *testing.T) {
	t1 := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	base := "Package: base-files\nStatus: install ok installed\nVersion: 12.4+deb12u5\nArchitecture: amd64\n"
	extra := base + "\nPackage: curl\nStatus: install ok installed\nVersion: 7.88.1-10+deb12u8\nArchitecture: amd64\n"
	var opens atomic.Int32
	root := func(status string, mtime time.Time) fs.FS {
		return countingFS{opens: &opens, MapFS: fstest.MapFS{
			"etc/os-release":                    {Data: []byte("ID=debian\nVERSION_ID=12\n")},
			"var/lib/dpkg/status":               {Data: []byte(status), ModTime: mtime},
			"var/lib/dpkg/info/base-files.list": {Data: []byte("/etc/debian_version\n")},
		}}
	}
	roots := map[int]fs.FS{
		201: root(base, t1), 202: root(base, t1), 203: root(base, t1), // same image, unchanged
		204: root(extra, t2), // same image, a package was installed in the container
		205: root(base, t1),  // other image, same content
		206: root(base, t1),  // no image ID known
	}
	open := func(pid int) (fs.FS, io.Closer, error) { return roots[pid], nopCloser{}, nil }
	docker := &ContainersResult{Runtime: "docker", Containers: []model.Container{
		{ID: "a1", PID: 201, ImageID: "sha256:img1"}, {ID: "a2", PID: 202, ImageID: "sha256:img1"},
		{ID: "a3", PID: 203, ImageID: "sha256:img1"}, {ID: "changed", PID: 204, ImageID: "sha256:img1"},
		{ID: "other", PID: 205, ImageID: "sha256:img2"}, {ID: "noimage", PID: 206},
	}}
	run := &Run{results: map[string]Result{"containers.docker": docker}}
	res, err := ContainerPkgsCollector{OpenRoot: open}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	r := as[*ContainerPkgsResult](t, res)
	if got := opens.Load(); got != 4 { // img1 once, changed, img2, noimage
		t.Errorf("status read %d times for 6 containers, want 4", got)
	}
	counts := map[string]int{}
	for id, inv := range r.Inventories {
		if inv.Status != model.StatusOK {
			t.Fatalf("%s: %+v", id, inv)
		}
		counts[id] = len(inv.Packages)
		if r.Indexes[id] == nil {
			t.Errorf("%s: no file index", id)
		}
	}
	want := map[string]int{"a1": 1, "a2": 1, "a3": 1, "changed": 2, "other": 1, "noimage": 1}
	if !reflect.DeepEqual(counts, want) {
		t.Errorf("package counts %v, want %v", counts, want)
	}
	if owner, _ := r.Indexes["a2"].Owner("/etc/debian_version"); owner != "base-files:amd64" {
		t.Errorf("shared index owner %q", owner)
	}
}
