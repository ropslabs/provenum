package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/collect"
	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// realPackages parses a real dpkg status file from testdata.
func realPackages(t *testing.T, distro string) []model.Package {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "..", "testdata", "rootfs", distro, "var", "lib", "dpkg", "status"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	pkgs, err := collect.ParseDpkgStatus(f, false, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	return pkgs
}

type env struct {
	t   *testing.T
	st  *store.SQLite
	in  *Ingester
	now time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	t0 := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	for _, name := range []string{"web-01", "web-02"} {
		h := store.Host{ID: "id-" + name, Name: name, Address: name, Port: 22, User: "provenum", Mode: store.ModeSSHInstalled,
			KeyStatus: store.KeyPending, CreatedAt: t0, UpdatedAt: t0}
		if err := st.CreateHost(context.Background(), h, store.AuditEntry{Actor: "t", Action: "host.create"}); err != nil {
			t.Fatal(err)
		}
	}
	e := &env{t: t, st: st, now: t0}
	e.in = New(st, quiet, Options{Now: func() time.Time { return e.now }})
	return e
}

// snapshot is a complete, successful snapshot: real Debian 12 packages, two
// units and one Docker container running Ubuntu 24.04.
func (e *env) snapshot(at time.Time) *model.Snapshot {
	e.t.Helper()
	running := true
	ok := func(name string) model.CollectorRun { return model.CollectorRun{Name: name, Status: model.StatusOK} }
	return &model.Snapshot{
		Schema: 1, CollectedAt: at,
		Agent: model.Agent{Name: "provenum-collect", Version: "0.1.0", Root: true},
		Collectors: []model.CollectorRun{ok("host"), ok("osrelease"), ok("kernel"), ok("dpkg"), ok("systemd"),
			ok("containers.docker"), {Name: "containers.podman", Status: model.StatusSkipped, Error: "podman is not installed"},
			ok("containerpkgs")},
		Host: &model.Host{Hostname: "web-01", MachineID: "0123456789abcdef0123456789abcdef", Arch: "x86_64",
			OS:     &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm", PrettyName: "Debian GNU/Linux 12 (bookworm)"},
			Kernel: &model.Kernel{Running: "6.1.0-28-amd64", NewestInstalled: "6.1.0-28-amd64", RunningIsNewest: &running}},
		Packages: realPackages(e.t, "debian-12"),
		Units: []model.Unit{
			{Name: "nginx.service", Type: "service", LoadState: "loaded", ActiveState: "active", SubState: "running", Package: "nginx:amd64"},
			{Name: "ssh.service", Type: "service", LoadState: "loaded", ActiveState: "active", SubState: "running", Package: "openssh-server:amd64"},
		},
		Containers: []model.Container{{
			ID: "c0ffee000001", Name: "demo-web-1", Runtime: "docker", Image: "example/web:1.4", ImageID: "sha256:aaa",
			State: "running", CreatedAt: time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC), Compose: &model.Compose{Project: "demo", Service: "web"},
			Inventory: &model.ContainerInventory{Status: model.StatusOK,
				OS: &model.OSRelease{ID: "ubuntu", VersionID: "24.04"}, Packages: realPackages(e.t, "ubuntu-24.04")},
		}},
	}
}

func (e *env) ingest(host string, s *model.Snapshot) (Summary, error) {
	e.t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.in.Ingest(context.Background(), "id-"+host, raw)
}

func (e *env) mustIngest(host string, s *model.Snapshot) Summary {
	e.t.Helper()
	sum, err := e.ingest(host, s)
	if err != nil {
		e.t.Fatal(err)
	}
	return sum
}

// journal returns the host's journal since at, oldest first, as
// "change subject [workload] name old->new" lines.
func (e *env) journal(host string, since time.Time) []string {
	e.t.Helper()
	entries, err := e.st.Journal(context.Background(), store.JournalQuery{HostID: "id-" + host, Since: since, Limit: 10000})
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, j := range slices.Backward(entries) {
		line := j.Change + " " + j.Subject + " "
		if j.Workload != "" {
			line += "[" + j.Workload + "] "
		}
		out = append(out, line+j.Name+" "+j.OldValue+"->"+j.NewValue)
	}
	return out
}

func (e *env) coverage(host string) map[string]store.Coverage {
	e.t.Helper()
	list, err := e.st.CoverageByHost(context.Background(), "id-"+host)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]store.Coverage{}
	for _, c := range list {
		out[c.Collector] = c
	}
	return out
}

func (e *env) components(host string, scope int64) map[string]store.Component {
	e.t.Helper()
	list, err := e.st.ComponentsByHost(context.Background(), "id-"+host, scope)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]store.Component{}
	for _, c := range list {
		out[c.Ref()] = c
	}
	return out
}

func (e *env) workloads(host string) map[string]store.Workload {
	e.t.Helper()
	list, err := e.st.WorkloadsByHost(context.Background(), "id-"+host)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]store.Workload{}
	for _, w := range list {
		out[w.Key] = w
	}
	return out
}

func setPackage(pkgs []model.Package, name, version string) []model.Package {
	out := slices.Clone(pkgs)
	for i := range out {
		if out[i].Name == name {
			out[i].Version, out[i].SourceVersion = version, version
		}
	}
	return out
}

func dropPackage(pkgs []model.Package, name string) []model.Package {
	return slices.DeleteFunc(slices.Clone(pkgs), func(p model.Package) bool { return p.Name == name })
}

func status(s *model.Snapshot, collector string, st model.CollectorStatus, msg string) {
	for i := range s.Collectors {
		if s.Collectors[i].Name == collector {
			s.Collectors[i].Status, s.Collectors[i].Error = st, msg
		}
	}
}

func wantJournal(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("journal:\n  got:\n    %s\n  want:\n    %s", strings.Join(got, "\n    "), strings.Join(want, "\n    "))
	}
}

func TestFirstIngestIsABaseline(t *testing.T) {
	e := newEnv(t)
	t0 := e.now
	s := e.snapshot(t0)
	sum := e.mustIngest("web-01", s)

	hostPkgs, ctrPkgs := len(s.Packages), len(s.Containers[0].Inventory.Packages)
	wantJournal(t, e.journal("web-01", time.Time{}),
		"baseline os os ->Debian GNU/Linux 12 (bookworm)",
		"baseline kernel kernel ->6.1.0-28-amd64",
		fmt.Sprintf("baseline package packages ->%d packages", hostPkgs),
		"baseline unit units ->2 units",
		"baseline container containers.docker ->1 container",
	)
	if sum.Journal != 5 || !slices.Equal(sum.Kept, []string{"containers.podman"}) {
		t.Errorf("summary %+v", sum)
	}
	if got := len(e.components("web-01", 0)); got != hostPkgs {
		t.Errorf("%d host packages stored, want %d", got, hostPkgs)
	}
	w := e.workloads("web-01")
	ctr := w["docker/c0ffee000001"]
	if len(w) != 3 || ctr.Name != "demo-web-1" || ctr.OSID != "ubuntu" || ctr.InventoryStatus != "ok" || ctr.ComposeService != "web" {
		t.Fatalf("workloads: %+v", w)
	}
	if got := len(e.components("web-01", ctr.ID)); got != ctrPkgs {
		t.Errorf("%d container packages stored, want %d", got, ctrPkgs)
	}
	a, err := e.st.AssetByHost(context.Background(), "id-web-01")
	if err != nil || a.OSID != "debian" || a.KernelRunning != "6.1.0-28-amd64" || !a.LastSeen.Equal(t0) || !a.FirstSeen.Equal(t0) ||
		a.RunningIsNewest == nil || !*a.RunningIsNewest || a.CollectorVersion != "0.1.0" {
		t.Errorf("asset %+v %v", a, err)
	}
	cov := e.coverage("web-01")
	if c := cov["dpkg"]; c.Status != "ok" || !c.LastSuccess.Equal(t0) || c.Failures != 0 || c.Hash == nil {
		t.Errorf("dpkg coverage %+v", c)
	}
	if c := cov["containers.podman"]; c.Status != "skipped" || !c.LastSuccess.IsZero() || c.Error == "" {
		t.Errorf("podman coverage %+v", c)
	}
}

func TestUnchangedSnapshotWritesNoChanges(t *testing.T) {
	e := newEnv(t)
	t0 := e.now
	e.mustIngest("web-01", e.snapshot(t0))
	t1 := t0.Add(15 * time.Minute)
	sum := e.mustIngest("web-01", e.snapshot(t1))
	if sum.Journal != 0 || !slices.Equal(sum.Unchanged, []string{"dpkg", "systemd", "containers.docker", "containerpkgs"}) {
		t.Errorf("summary %+v", sum)
	}
	if got := e.journal("web-01", t1); len(got) != 0 {
		t.Errorf("journal: %v", got)
	}
	if c := e.coverage("web-01")["dpkg"]; !c.LastSuccess.Equal(t1) || !c.LastRun.Equal(t1) {
		t.Errorf("coverage not advanced: %+v", c)
	}
	if a, _ := e.st.AssetByHost(context.Background(), "id-web-01"); !a.LastSeen.Equal(t1) || !a.FirstSeen.Equal(t0) {
		t.Errorf("asset %+v", a)
	}
}

func TestPackageChangesAreJournaled(t *testing.T) {
	e := newEnv(t)
	t0 := e.now
	e.mustIngest("web-01", e.snapshot(t0))
	before := e.components("web-01", 0)

	t1 := t0.Add(15 * time.Minute)
	s := e.snapshot(t1)
	s.Packages = setPackage(s.Packages, "openssl", "3.0.99-1~deb12u1")
	s.Packages = dropPackage(s.Packages, "curl")
	s.Packages = append(s.Packages, model.Package{Name: "jq", Arch: "amd64", Version: "1.6-2.1", SourceName: "jq",
		SourceVersion: "1.6-2.1", Status: "installed", Want: "install"})
	e.mustIngest("web-01", s)

	wantJournal(t, e.journal("web-01", t1),
		"changed package openssl:amd64 "+before["openssl:amd64"].Version+"->3.0.99-1~deb12u1",
		"added package jq:amd64 ->1.6-2.1",
		"removed package curl:amd64 "+before["curl:amd64"].Version+"->",
	)
	after := e.components("web-01", 0)
	if c := after["openssl:amd64"]; c.Version != "3.0.99-1~deb12u1" || !c.FirstSeen.Equal(t0) {
		t.Errorf("openssl %+v (first_seen must stay)", c)
	}
	if _, ok := after["curl:amd64"]; ok {
		t.Error("curl still stored")
	}
	if c := after["jq:amd64"]; !c.FirstSeen.Equal(t1) {
		t.Errorf("jq %+v", c)
	}
}

func TestFailedCollectorKeepsDataAndJournalsNothing(t *testing.T) {
	e := newEnv(t)
	t0 := e.now
	e.mustIngest("web-01", e.snapshot(t0))
	before := len(e.components("web-01", 0))

	for i := 1; i <= 3; i++ {
		at := t0.Add(time.Duration(i) * 15 * time.Minute)
		s := e.snapshot(at)
		s.Packages = nil // a failed collector's section is omitted
		status(s, "dpkg", model.StatusFailed, "open /var/lib/dpkg/status: permission denied")
		sum := e.mustIngest("web-01", s)
		if !slices.Contains(sum.Kept, "dpkg") {
			t.Errorf("run %d: dpkg not reported kept: %+v", i, sum)
		}
		c := e.coverage("web-01")["dpkg"]
		if c.Status != "failed" || c.Failures != i || !c.LastSuccess.Equal(t0) || !strings.Contains(c.Error, "permission denied") {
			t.Errorf("run %d: coverage %+v", i, c)
		}
	}
	if got := e.journal("web-01", t0.Add(time.Minute)); len(got) != 0 {
		t.Errorf("journal: %v", got)
	}
	if got := len(e.components("web-01", 0)); got != before {
		t.Errorf("%d packages after failures, want %d kept", got, before)
	}

	// The next successful run diffs against the kept data, not a baseline.
	t4 := t0.Add(time.Hour)
	s := e.snapshot(t4)
	s.Packages = setPackage(s.Packages, "curl", "9.9.9-1")
	e.mustIngest("web-01", s)
	if got := e.journal("web-01", t4); len(got) != 1 || !strings.HasPrefix(got[0], "changed package curl:amd64 ") {
		t.Errorf("journal after recovery: %v", got)
	}
	if c := e.coverage("web-01")["dpkg"]; c.Failures != 0 || c.Status != "ok" {
		t.Errorf("coverage after recovery %+v", c)
	}
}

// Stopping Docker fails the containers collector: the containers stay, no
// removal is journaled (ROADMAP M2 acceptance).
func TestDockerStoppedKeepsContainers(t *testing.T) {
	e := newEnv(t)
	t0 := e.now
	e.mustIngest("web-01", e.snapshot(t0))
	before := e.workloads("web-01")
	ctrPkgs := len(e.components("web-01", before["docker/c0ffee000001"].ID))

	t1 := t0.Add(15 * time.Minute)
	s := e.snapshot(t1)
	s.Containers = nil
	status(s, "containers.docker", model.StatusFailed, "docker is installed but its API socket /run/docker.sock is not available")
	status(s, "containerpkgs", model.StatusSkipped, "no container runtime collector succeeded")
	e.mustIngest("web-01", s)

	if got := e.journal("web-01", t1); len(got) != 0 {
		t.Errorf("journal: %v", got)
	}
	after := e.workloads("web-01")
	if len(after) != len(before) {
		t.Errorf("workloads %d -> %d", len(before), len(after))
	}
	if got := len(e.components("web-01", after["docker/c0ffee000001"].ID)); got != ctrPkgs {
		t.Errorf("container packages %d -> %d", ctrPkgs, got)
	}
	if c := e.coverage("web-01")["containers.docker"]; c.Status != "failed" || c.Failures != 1 || !c.LastSuccess.Equal(t0) {
		t.Errorf("coverage %+v", c)
	}
}

func TestRecreatedContainerAndPackageChangesInside(t *testing.T) {
	e := newEnv(t)
	t0 := e.now
	e.mustIngest("web-01", e.snapshot(t0))
	oldID := e.workloads("web-01")["docker/c0ffee000001"].ID

	// A package changes inside the same container: journaled with its name.
	t1 := t0.Add(15 * time.Minute)
	s := e.snapshot(t1)
	inv := s.Containers[0].Inventory
	inv.Packages = setPackage(inv.Packages, "bash", "9.9-1ubuntu1")
	e.mustIngest("web-01", s)
	got := e.journal("web-01", t1)
	if len(got) != 1 || !strings.HasPrefix(got[0], "changed package [demo-web-1] bash:amd64 ") {
		t.Errorf("journal: %v", got)
	}

	// Compose recreates it with a new image: removed + added, the new
	// container's packages are its baseline, the old ones are gone.
	t2 := t0.Add(30 * time.Minute)
	s = e.snapshot(t2)
	s.Containers[0].ID, s.Containers[0].Image, s.Containers[0].ImageID = "c0ffee000002", "example/web:1.5", "sha256:bbb"
	e.mustIngest("web-01", s)
	wantJournal(t, e.journal("web-01", t2),
		"added container demo-web-1 ->example/web:1.5",
		"removed container demo-web-1 example/web:1.4->",
	)
	w := e.workloads("web-01")
	if _, ok := w["docker/c0ffee000001"]; ok {
		t.Error("old container still stored")
	}
	if n := len(e.components("web-01", oldID)); n != 0 {
		t.Errorf("%d packages of the removed container left", n)
	}
	if n := len(e.components("web-01", w["docker/c0ffee000002"].ID)); n != len(inv.Packages) {
		t.Errorf("new container has %d packages, want %d", n, len(inv.Packages))
	}
}

func TestContainerInventoryFailureKeepsItsPackages(t *testing.T) {
	e := newEnv(t)
	t0 := e.now
	e.mustIngest("web-01", e.snapshot(t0))
	id := e.workloads("web-01")["docker/c0ffee000001"].ID
	n := len(e.components("web-01", id))

	t1 := t0.Add(15 * time.Minute)
	s := e.snapshot(t1)
	s.Containers[0].State = "exited"
	s.Containers[0].Inventory = &model.ContainerInventory{Status: model.StatusSkipped,
		Error: "container is not running; its packages can only be read while it runs"}
	e.mustIngest("web-01", s)
	w := e.workloads("web-01")["docker/c0ffee000001"]
	if w.State != "exited" || w.InventoryStatus != "skipped" || w.OSID != "ubuntu" {
		t.Errorf("workload %+v", w)
	}
	if got := len(e.components("web-01", id)); got != n {
		t.Errorf("packages %d -> %d", n, got)
	}
	if got := e.journal("web-01", t1); len(got) != 0 {
		t.Errorf("journal: %v", got)
	}

	// Running again with an unchanged inventory: no journal entries, since
	// its packages were known before.
	t2 := t0.Add(30 * time.Minute)
	e.mustIngest("web-01", e.snapshot(t2))
	if got := e.journal("web-01", t2); len(got) != 0 {
		t.Errorf("journal: %v", got)
	}
}

func TestUnitsKernelAndOS(t *testing.T) {
	e := newEnv(t)
	t0 := e.now
	e.mustIngest("web-01", e.snapshot(t0))

	t1 := t0.Add(24 * time.Hour)
	s := e.snapshot(t1)
	s.Units[0].ActiveState, s.Units[0].SubState = "failed", "failed" // state: stored, not journaled
	s.Units = append(s.Units[:1], model.Unit{Name: "redis-server.service", Type: "service", ActiveState: "active", SubState: "running"})
	s.Host.Kernel.Running = "6.1.0-29-amd64"
	s.Host.OS = &model.OSRelease{ID: "debian", VersionID: "13", VersionCodename: "trixie", PrettyName: "Debian GNU/Linux 13 (trixie)"}
	e.mustIngest("web-01", s)
	wantJournal(t, e.journal("web-01", t1),
		"changed os os Debian GNU/Linux 12 (bookworm)->Debian GNU/Linux 13 (trixie)",
		"changed kernel kernel 6.1.0-28-amd64->6.1.0-29-amd64",
		"added unit redis-server.service ->active",
		"removed unit ssh.service active->",
	)
	w := e.workloads("web-01")
	if w["nginx.service"].State != "failed" || !w["nginx.service"].FirstSeen.Equal(t0) {
		t.Errorf("nginx %+v", w["nginx.service"])
	}
}

func TestOlderAndInvalidSnapshotsAreRefused(t *testing.T) {
	e := newEnv(t)
	t0 := e.now
	e.mustIngest("web-01", e.snapshot(t0))
	if _, err := e.ingest("web-01", e.snapshot(t0.Add(-time.Minute))); !errors.Is(err, ErrOlderSnapshot) {
		t.Errorf("older snapshot: %v", err)
	}
	// The same snapshot again is harmless.
	if sum, err := e.ingest("web-01", e.snapshot(t0)); err != nil || sum.Journal != 0 {
		t.Errorf("same snapshot: %+v %v", sum, err)
	}
	for name, raw := range map[string]string{
		"not json":      "nope",
		"schema 2":      `{"schema":2,"collected_at":"2026-12-04T08:00:00Z","collectors":[{"name":"dpkg","status":"ok"}]}`,
		"no collectors": `{"schema":1,"collected_at":"2026-12-04T08:00:00Z","collectors":[]}`,
		"no time":       `{"schema":1,"collectors":[{"name":"dpkg","status":"ok"}]}`,
	} {
		if _, err := e.in.Ingest(context.Background(), "id-web-01", []byte(raw)); !errors.Is(err, ErrInvalidSnapshot) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.in.Ingest(context.Background(), "id-nope", mustJSON(t, e.snapshot(t0))); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown host: %v", err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCollectFailedMarksEveryCollector(t *testing.T) {
	e := newEnv(t)
	t0 := e.now
	e.mustIngest("web-01", e.snapshot(t0))
	for i := 1; i <= 3; i++ {
		if err := e.in.CollectFailed(context.Background(), "id-web-01", t0.Add(time.Duration(i)*time.Minute), "cannot reach the host"); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range e.coverage("web-01") {
		if c.Status != "failed" || c.Failures != 3 || c.Error != "host not collected: cannot reach the host" {
			t.Errorf("%s: %+v", name, c)
		}
	}
	if len(e.components("web-01", 0)) == 0 || len(e.workloads("web-01")) != 3 {
		t.Error("data lost on an unreachable host")
	}
	// A host never collected has no coverage rows to mark: no error.
	if err := e.in.CollectFailed(context.Background(), "id-web-02", t0, "x"); err != nil {
		t.Fatal(err)
	}
}

func TestSharedMachineIDAndHostRemoval(t *testing.T) {
	e := newEnv(t)
	e.mustIngest("web-01", e.snapshot(e.now))
	e.mustIngest("web-02", e.snapshot(e.now)) // a clone: same machine ID
	shared, err := e.st.SharedMachineIDs(context.Background())
	if err != nil || !slices.Equal(shared["id-web-01"], []string{"id-web-02"}) || !slices.Equal(shared["id-web-02"], []string{"id-web-01"}) {
		t.Errorf("shared: %v %v", shared, err)
	}
	if a, _ := e.st.AssetByHost(context.Background(), "id-web-01"); a.HostID != "id-web-01" {
		t.Error("assets merged")
	}

	if err := e.st.DeleteHost(context.Background(), "web-02", store.AuditEntry{Actor: "t", Action: "host.delete"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.AssetByHost(context.Background(), "id-web-02"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("asset outlived its host: %v", err)
	}
	if n := len(e.components("web-02", 0)) + len(e.workloads("web-02")) + len(e.journal("web-02", time.Time{})) + len(e.coverage("web-02")); n != 0 {
		t.Errorf("%d rows outlived the host", n)
	}
	if len(e.components("web-01", 0)) == 0 {
		t.Error("the other host lost its data")
	}
}

func TestPruneJournal(t *testing.T) {
	e := newEnv(t)
	e.mustIngest("web-01", e.snapshot(e.now))
	n, err := e.st.PruneJournal(context.Background(), e.now.Add(time.Second))
	if err != nil || n != 5 {
		t.Errorf("pruned %d %v", n, err)
	}
}
