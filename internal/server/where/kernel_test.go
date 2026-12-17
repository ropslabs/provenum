package where

import (
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/ingest"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

const (
	kernelCVE = "CVE-2099-1001"
	kernelFix = "6.1.160-1"
	kernelNew = "6.1.170-1"
	kernelOld = "6.1.150-1"
)

// kernelFleet has five bookworm hosts for one kernel CVE fixed in
// kernelFix. linux-libc-dev is at kernelNew everywhere, the fix included:
// it is of the kernel's source, but not the kernel.
//   - k-fixed runs kernelNew (build known);
//   - k-old runs kernelOld; apt offers no newer kernel;
//   - k-build runs the image package kernelNew, its build is unknown;
//   - k-nokernel-pkg is a container or WSL host: no kernel package, a
//     container with linux-libc-dev kernelNew (seen in the demo: "fixed",
//     "No action needed");
//   - k-collector-failed: the kernel collector failed.
func kernelFleet(t *testing.T) store.Store {
	t.Helper()
	ctx := t.Context()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	gen, err := st.BeginFeedImport(ctx, match.TrackerFeed)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertDebianAdvisories(ctx, gen, []store.DebianAdvisory{
		{Release: "bookworm", Source: "linux", Advisory: kernelCVE, Status: "resolved", FixedVersion: kernelFix, Urgency: "high"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CommitFeedImport(ctx, store.FeedState{Name: match.TrackerFeed, Gen: gen, LastAttempt: now, LastSuccess: now,
		LastChange: now, Records: 1, Releases: []string{"bookworm"}}, nil); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := func() time.Time { return now }
	in := ingest.New(st, log, ingest.Options{Now: clock})
	m, err := match.New(st, log, match.Options{Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	ok := func(n string) model.CollectorRun { return model.CollectorRun{Name: n, Status: model.StatusOK} }
	pkg := func(name, version string) model.Package {
		return model.Package{Name: name, Arch: "amd64", Version: version, SourceName: "linux", SourceVersion: version,
			Status: "installed", Want: "install"}
	}
	libc := model.Package{Name: "libc6", Arch: "amd64", Version: "2.36-9+deb12u13", SourceName: "glibc",
		SourceVersion: "2.36-9+deb12u13", Status: "installed", Want: "install"}
	debianKernel := func(image, version string) (*model.Kernel, []model.Package) {
		release := strings.TrimPrefix(image, "linux-image-")
		return &model.Kernel{Running: release, Build: "#1 SMP PREEMPT_DYNAMIC Debian " + version + " (2026-11-01)",
				RunningPackage: image, Installed: []model.KernelImage{{Package: image, Version: version, Release: release}}},
			[]model.Package{libc, pkg(image, version), pkg("linux-libc-dev", kernelNew)}
	}
	for _, h := range []struct {
		name       string
		snap       func(s *model.Snapshot)
		containers bool
	}{
		{"k-fixed", func(s *model.Snapshot) {
			s.Host.Kernel, s.Packages = debianKernel("linux-image-6.1.0-49-amd64", kernelNew)
		}, false},
		{"k-old", func(s *model.Snapshot) {
			s.Host.Kernel, s.Packages = debianKernel("linux-image-6.1.0-40-amd64", kernelOld)
		}, false},
		{"k-build", func(s *model.Snapshot) {
			s.Host.Kernel, s.Packages = debianKernel("linux-image-6.1.0-49-amd64", kernelNew)
			s.Host.Kernel.Build = "#1 SMP PREEMPT_DYNAMIC"
		}, false},
		{"k-nokernel-pkg", func(s *model.Snapshot) {
			s.Host.Kernel = &model.Kernel{Running: "6.6.87.2-microsoft-standard-WSL2", Build: "#1 SMP PREEMPT_DYNAMIC Thu Jun  5 18:30:46 UTC 2025",
				Installed: []model.KernelImage{}}
			s.Packages = []model.Package{libc}
			s.Collectors = append(s.Collectors, ok("containers.docker"), ok("containerpkgs"))
			s.Containers = []model.Container{{ID: "c1", Name: "app", Runtime: "docker", Image: "debian:12", ImageID: "sha256:3333cccc",
				State: "running", Inventory: &model.ContainerInventory{Status: model.StatusOK,
					OS:       &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm"},
					Packages: []model.Package{libc, pkg("linux-libc-dev", kernelNew)}}}}
		}, true},
		{"k-collector-failed", func(s *model.Snapshot) {
			_, s.Packages = debianKernel("linux-image-6.1.0-49-amd64", kernelNew)
			s.Collectors[len(s.Collectors)-1] = model.CollectorRun{Name: "kernel", Status: model.StatusFailed, Error: "uname: not permitted"}
		}, false},
	} {
		id := "id-" + h.name
		host := store.Host{ID: id, Name: h.name, Address: h.name + ".example.test", Port: 22, User: "provenum",
			Mode: store.ModeSSHInstalled, KeyStatus: store.KeyPending, CreatedAt: now, UpdatedAt: now}
		if err := st.CreateHost(ctx, host, store.AuditEntry{Actor: "test", Action: "host.create", At: now}); err != nil {
			t.Fatal(err)
		}
		snap := model.Snapshot{Schema: model.SnapshotSchemaVersion, CollectedAt: now,
			Agent:      model.Agent{Name: "provenum-collect", Version: "test", Root: true},
			Collectors: []model.CollectorRun{ok("osrelease"), ok("dpkg"), ok("aptsources"), ok("kernel")},
			Host: &model.Host{Hostname: h.name, OS: &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm",
				PrettyName: "Debian GNU/Linux 12 (bookworm)"}},
			AptLists: []model.AptList{{ID: "main", Codename: "bookworm", ModifiedAt: now.Add(-time.Hour)}},
			AptSources: []model.AptSource{{File: "/etc/apt/sources.list.d/debian.sources", Types: []string{"deb"},
				Suites: []string{"bookworm"}, Components: []string{"main"}}},
		}
		h.snap(&snap)
		raw, err := json.Marshal(snap)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := in.Ingest(ctx, id, raw, now); err != nil {
			t.Fatal(err)
		}
		if err := st.RecordScan(ctx, store.ScanRun{HostID: id, Trigger: "manual", StartedAt: now, FinishedAt: now, Status: "ok"},
			&store.Snapshot{HostID: id, CollectedAt: now, ReceivedAt: now, JSON: raw}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Host(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

// TestSearchKernelCVE: a kernel CVE is answered from the running kernel of
// each host alone. Packages of the kernel's source that are not the running
// kernel (linux-libc-dev, on the host or in a container) say nothing, and a
// host whose running kernel cannot be assessed is unknown, never "not
// installed" (found in the M4 step 2 drill on the demo).
func TestSearchKernelCVE(t *testing.T) {
	st := kernelFleet(t)
	r := run(t, st, kernelCVE)
	want := []string{
		"k-build package linux: " + StateUnknown,
		"k-fixed package linux: " + StateFixed,
		"k-old package linux: " + StateFixNotInstallable,
	}
	if got := lines(r); !slices.Equal(got, want) {
		t.Fatalf("matches:\n got %q\nwant %q", got, want)
	}
	byHost := map[string]Match{}
	for _, m := range r.Matches {
		byHost[m.Host] = m
		if m.InUse != UseYes || !slices.Equal(m.UsedBy, []string{store.UsageRunningKernel}) {
			t.Errorf("%s: use %s %v, want the running kernel", m.Host, m.InUse, m.UsedBy)
		}
		if len(m.Packages) != 1 || m.Packages[0].Name == "linux-libc-dev" {
			t.Errorf("%s: packages %+v, want the kernel image only", m.Host, m.Packages)
		}
	}
	if m := byHost["k-fixed"]; m.Version != kernelNew || m.Detail != "fixed in "+kernelFix+"; running kernel "+kernelNew {
		t.Errorf("k-fixed: %+v", m)
	}
	if m := byHost["k-old"]; m.Version != kernelOld {
		t.Errorf("k-old: version %q, want the running kernel %s", m.Version, kernelOld)
	}
	if m := byHost["k-build"]; m.Detail != "build of the running kernel unknown: its package linux-image-6.1.0-49-amd64 "+kernelNew+
		" is at or above the fix ("+kernelFix+"), the running build may be older" {
		t.Errorf("k-build: %q", m.Detail)
	}
	if r.NotInstalled != 0 {
		t.Errorf("not installed %d, want 0: every host runs a kernel", r.NotInstalled)
	}
	u := unknown(r)
	if !slices.Equal(u["no Debian kernel package: kernel not checked"], []string{"k-nokernel-pkg"}) ||
		!slices.Equal(u["kernel unknown: kernel not checked"], []string{"k-collector-failed"}) || len(u) != 2 {
		t.Errorf("unknown %+v", r.Unknown)
	}
	wantAnswer(t, r, AnswerAction, "Action needed on 1 host: fix not installable · fixed on 1 · unknown on 3")
}
