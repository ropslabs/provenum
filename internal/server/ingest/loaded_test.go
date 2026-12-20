package ingest

import (
	"context"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// loaded reads the host's versions kept for a restart.
func (e *env) loaded(host string) map[string]store.LoadedVersion {
	e.t.Helper()
	var out map[string]store.LoadedVersion
	err := e.st.Ingest(context.Background(), "id-"+host, func(inv store.Inventory) (*store.InventoryChanges, error) {
		var err error
		out, err = inv.Loaded()
		return nil, err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// withProcesses adds a successful procmaps run with the given groups.
func withProcesses(s *model.Snapshot, groups ...model.ProcessGroup) *model.Snapshot {
	s.Collectors = append(s.Collectors, model.CollectorRun{Name: "procmaps", Status: model.StatusOK})
	s.Processes = groups
	return s
}

// mapsOldSSL is nginx.service still mapping the replaced libssl.so.3.
func mapsOldSSL(kind string) model.ProcessGroup {
	g := model.ProcessGroup{Kind: kind, Processes: 1, PackageIndex: "ok", RestartNeeded: []model.RestartNeeded{{PID: 812, Comm: "nginx",
		DeletedFiles: []model.DeletedFile{{Path: "/usr/lib/x86_64-linux-gnu/libssl.so.3", Package: "libssl3:amd64"}}}}}
	if kind == model.WorkloadUnit {
		g.Unit = "nginx.service"
	} else {
		g.ContainerID = "c0ffee000001"
	}
	return g
}

func version(pkgs []model.Package, name string) string {
	for _, p := range pkgs {
		if p.Name == name {
			return p.Version
		}
	}
	return ""
}

// ADR 0013 amendment: the row kept is the oldest version whose files are
// still loaded; a newer version installed in between does not replace it.
// It goes when the process restarts.
func TestLoadedKeepsOldestVersion(t *testing.T) {
	e := newEnv(t)
	at := e.now
	base := e.snapshot(at)
	u1 := version(base.Packages, "libssl3")
	if u1 == "" {
		t.Fatal("no libssl3 in the fixture")
	}
	e.mustIngest("web-01", withProcesses(base))

	// Upgraded to u2: nginx still maps the old library.
	at = at.Add(time.Hour)
	upgradedAt := at
	s := withProcesses(e.snapshot(at), mapsOldSSL(model.WorkloadUnit))
	s.Packages = setPackage(s.Packages, "libssl3", "3.0.99-1~deb12u1")
	e.mustIngest("web-01", s)
	got := e.loaded("web-01")
	want := store.LoadedVersion{Name: "libssl3", Arch: "amd64", Version: u1, SourceName: "openssl", SourceVersion: u1, ReplacedAt: upgradedAt}
	if len(got) != 1 || got["libssl3:amd64"] != want {
		t.Fatalf("after the upgrade: %+v, want %+v", got, want)
	}

	// u3, still running since u1: the row stays u1.
	at = at.Add(time.Hour)
	s = withProcesses(e.snapshot(at), mapsOldSSL(model.WorkloadUnit))
	s.Packages = setPackage(s.Packages, "libssl3", "3.0.99-1~deb12u2")
	e.mustIngest("web-01", s)
	if got := e.loaded("web-01"); got["libssl3:amd64"] != want {
		t.Fatalf("after u3: %+v", got)
	}

	// procmaps failed, then dpkg failed: unknown is not absent.
	at = at.Add(time.Hour)
	s = withProcesses(e.snapshot(at))
	s.Packages = setPackage(s.Packages, "libssl3", "3.0.99-1~deb12u2")
	status(s, "procmaps", model.StatusFailed, "permission denied")
	e.mustIngest("web-01", s)
	at = at.Add(time.Hour)
	s = withProcesses(e.snapshot(at), mapsOldSSL(model.WorkloadUnit))
	status(s, "dpkg", model.StatusFailed, "dpkg database locked")
	e.mustIngest("web-01", s)
	if got := e.loaded("web-01"); got["libssl3:amd64"] != want {
		t.Fatalf("while unknown: %+v", got)
	}

	// nginx restarted; only a container maps its own copy.
	at = at.Add(time.Hour)
	s = withProcesses(e.snapshot(at), mapsOldSSL(model.WorkloadContainer))
	s.Packages = setPackage(s.Packages, "libssl3", "3.0.99-1~deb12u2")
	e.mustIngest("web-01", s)
	if got := e.loaded("web-01"); len(got) != 0 {
		t.Fatalf("after the restart: %+v", got)
	}
}

// The host's first package list keeps nothing without dpkg's log: the
// version before is unknown, even while processes map deleted files.
func TestLoadedUnknownPreviousVersionKeepsNothing(t *testing.T) {
	e := newEnv(t)
	e.mustIngest("web-01", withProcesses(e.snapshot(e.now), mapsOldSSL(model.WorkloadUnit)))
	if got := e.loaded("web-01"); len(got) != 0 {
		t.Fatalf("first scan: %+v", got)
	}
}

// nginxSince is mapsOldSSL with nginx started at start.
func nginxSince(start time.Time) model.ProcessGroup {
	g := mapsOldSSL(model.WorkloadUnit)
	g.RestartNeeded[0].Start = start
	return g
}

// withLog adds a successful dpkglog run with the given upgrades, complete
// since since.
func withLog(s *model.Snapshot, since time.Time, ups ...model.PackageUpgrade) *model.Snapshot {
	s.Collectors = append(s.Collectors, model.CollectorRun{Name: "dpkglog", Status: model.StatusOK})
	s.PackageLog = &model.PackageLog{Since: since, Upgrades: append([]model.PackageUpgrade{}, ups...)}
	return s
}

// The restart gap (ADR 0010): on the host's first scan, dpkg's log tells
// which version a process that started before the upgrade loaded, and that
// version is kept. When the log cannot tell, nothing is.
func TestLoadedFromLogOnFirstScan(t *testing.T) {
	started := time.Date(2026, 6, 15, 8, 0, 0, 0, time.UTC)
	upgraded := time.Date(2026, 7, 1, 10, 0, 7, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		since time.Time
		start time.Time
		want  string // version kept; "" none
	}{
		{"started before the upgrade", started.Add(-24 * time.Hour), started, "3.0.11-1~deb12u2"},
		{"started after it: loaded the installed version", started.Add(-24 * time.Hour), upgraded.Add(time.Hour), ""},
		{"the log starts after the process", started.Add(time.Hour), started, ""},
		{"start unknown", started.Add(-24 * time.Hour), time.Time{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			s := withProcesses(e.snapshot(e.now), nginxSince(tc.start))
			u1 := version(s.Packages, "libssl3")
			withLog(s, tc.since, model.PackageUpgrade{Time: upgraded, Package: "libssl3:amd64", From: "3.0.11-1~deb12u2", To: u1})
			e.mustIngest("web-01", s)
			got := e.loaded("web-01")
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("kept %+v, want none", got)
				}
				return
			}
			want := store.LoadedVersion{Name: "libssl3", Arch: "amd64", Version: tc.want, SourceName: "openssl", SourceVersion: tc.want,
				ReplacedAt: e.now}
			if len(got) != 1 || got["libssl3:amd64"] != want {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}

// After an upgrade Provenum has seen (u1 → u2), the log's version counts
// only when the log covers the process's start, and then the older of the
// two is kept: the process may have started before u1; a log that says
// newer than u1 contradicts the upgrade seen.
func TestLoadedFromLogAfterUpgradeSeen(t *testing.T) {
	started := time.Date(2026, 6, 15, 8, 0, 0, 0, time.UTC)
	const u0, u2 = "3.0.11-1~deb12u1", "3.0.99-1~deb12u1"
	for _, tc := range []struct {
		name  string
		since time.Time // the log's first entry
		from  string    // version the log says nginx loaded; "" u1
		want  string    // version kept; "" u1
	}{
		{"the log covers the start: the version before u1", started.Add(-time.Hour), u0, u0},
		{"the log is rotated after the start: u1", started.Add(2 * time.Hour), u0, ""},
		{"the log is cut off just after the start: u1", started.Add(time.Second), u0, ""},
		{"the log says newer than u1: the older, u1", started.Add(-time.Hour), "3.0.50-1~deb12u1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			at := e.now
			base := e.snapshot(at)
			u1 := version(base.Packages, "libssl3")
			e.mustIngest("web-01", withProcesses(base))
			at = at.Add(time.Hour)
			s := withProcesses(e.snapshot(at), nginxSince(started))
			s.Packages = setPackage(s.Packages, "libssl3", u2)
			from := tc.from
			if from == "" {
				from = u1
			}
			// What the log holds of the upgrades: the first after the start
			// replaced from.
			withLog(s, tc.since,
				model.PackageUpgrade{Time: started.Add(time.Hour), Package: "libssl3:amd64", From: from, To: u1},
				model.PackageUpgrade{Time: at.Add(-time.Minute), Package: "libssl3:amd64", From: u1, To: u2})
			e.mustIngest("web-01", s)
			want := tc.want
			if want == "" {
				want = u1
			}
			got := e.loaded("web-01")["libssl3:amd64"]
			if got.Version != want || got.SourceVersion != want || !got.ReplacedAt.Equal(at) {
				t.Fatalf("got %+v, want %s replaced at %s", got, want, at)
			}
		})
	}
}

// A row stored before is lowered when a later log shows the process
// started before its version; it keeps when the replacement was seen. A
// newer version from the log, or a log that cannot tell, leaves it.
func TestLoadedFromLogLowersStoredRow(t *testing.T) {
	started := time.Date(2026, 6, 15, 8, 0, 0, 0, time.UTC)
	const u0, u2 = "3.0.11-1~deb12u1", "3.0.99-1~deb12u1"
	e := newEnv(t)
	at := e.now
	base := e.snapshot(at)
	u1 := version(base.Packages, "libssl3")
	e.mustIngest("web-01", withProcesses(base))
	at = at.Add(time.Hour)
	seen := at
	s := withProcesses(e.snapshot(at), nginxSince(started))
	s.Packages = setPackage(s.Packages, "libssl3", u2)
	e.mustIngest("web-01", s) // no log: the row keeps u1
	scan := func(since time.Time, from string) store.LoadedVersion {
		t.Helper()
		at = at.Add(time.Hour)
		s := withProcesses(e.snapshot(at), nginxSince(started))
		s.Packages = setPackage(s.Packages, "libssl3", u2)
		withLog(s, since,
			model.PackageUpgrade{Time: started.Add(time.Hour), Package: "libssl3:amd64", From: from, To: u1},
			model.PackageUpgrade{Time: seen.Add(-time.Minute), Package: "libssl3:amd64", From: u1, To: u2})
		e.mustIngest("web-01", s)
		return e.loaded("web-01")["libssl3:amd64"]
	}
	if got := scan(started.Add(-time.Hour), "3.0.50-1~deb12u1"); got.Version != u1 {
		t.Fatalf("log newer than the row: %+v, want %s", got, u1)
	}
	if got := scan(started.Add(time.Hour), u0); got.Version != u1 {
		t.Fatalf("log rotated after the start: %+v, want %s", got, u1)
	}
	if got := scan(started.Add(-time.Hour), u0); got.Version != u0 || got.SourceVersion != u0 || !got.ReplacedAt.Equal(seen) {
		t.Fatalf("log covers the start: %+v, want %s replaced at %s", got, u0, seen)
	}
	if got := scan(started.Add(time.Hour), u1); got.Version != u0 {
		t.Fatalf("later, the log rotated: %+v, want %s", got, u0)
	}
}

func TestLoadedEnds(t *testing.T) {
	tests := []struct {
		name string
		// next changes the snapshot after the upgrade.
		next func(s *model.Snapshot, u1 string)
		kept bool
	}{
		{"still loaded", func(*model.Snapshot, string) {}, true},
		{"package removed", func(s *model.Snapshot, _ string) { s.Packages = dropPackage(s.Packages, "libssl3") }, false},
		{"kept version installed again", func(s *model.Snapshot, u1 string) { s.Packages = setPackage(s.Packages, "libssl3", u1) }, false},
		{"host processes not mapped to packages", func(s *model.Snapshot, _ string) {
			s.Processes = []model.ProcessGroup{{Kind: model.WorkloadOther, PackageIndex: "unavailable"}}
		}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			at := e.now
			base := e.snapshot(at)
			u1 := version(base.Packages, "libssl3")
			e.mustIngest("web-01", withProcesses(base))
			at = at.Add(time.Hour)
			s := withProcesses(e.snapshot(at), mapsOldSSL(model.WorkloadUnit))
			s.Packages = setPackage(s.Packages, "libssl3", "3.0.99-1~deb12u1")
			e.mustIngest("web-01", s)
			at = at.Add(time.Hour)
			s = withProcesses(e.snapshot(at), mapsOldSSL(model.WorkloadUnit))
			s.Packages = setPackage(s.Packages, "libssl3", "3.0.99-1~deb12u1")
			tc.next(s, u1)
			e.mustIngest("web-01", s)
			if got := e.loaded("web-01"); (len(got) == 1) != tc.kept {
				t.Fatalf("kept %v, want %v: %+v", len(got) == 1, tc.kept, got)
			}
		})
	}
}

// An upgrade while procmaps cannot tell starts a row: whether old code
// still runs is unknown. The next run that can tell keeps or drops it.
func TestLoadedUpgradeWhileUnknown(t *testing.T) {
	for _, stillMapped := range []bool{true, false} {
		e := newEnv(t)
		at := e.now
		e.mustIngest("web-01", withProcesses(e.snapshot(at)))
		at = at.Add(time.Hour)
		s := withProcesses(e.snapshot(at))
		s.Packages = setPackage(s.Packages, "libssl3", "3.0.99-1~deb12u1")
		status(s, "procmaps", model.StatusFailed, "permission denied")
		e.mustIngest("web-01", s)
		if got := e.loaded("web-01"); len(got) != 1 {
			t.Fatalf("upgrade while unknown: %+v", got)
		}
		at = at.Add(time.Hour)
		s = withProcesses(e.snapshot(at))
		if stillMapped {
			s.Processes = []model.ProcessGroup{mapsOldSSL(model.WorkloadUnit)}
		}
		s.Packages = setPackage(s.Packages, "libssl3", "3.0.99-1~deb12u1")
		e.mustIngest("web-01", s)
		if got := e.loaded("web-01"); (len(got) == 1) != stillMapped {
			t.Errorf("still mapped %v: %+v", stillMapped, got)
		}
	}
}

// Two processes hold different old versions (A since u1, B since u2, u3
// installed): after A restarts, B still maps replaced files, so the row
// stays at u1. procmaps does not tell which version a process loaded:
// rather too much than too little (maintainer, 2026-12-20).
func TestLoadedStaysWhileAnyProcessMapsOldFiles(t *testing.T) {
	e := newEnv(t)
	at := e.now
	base := e.snapshot(at)
	u1 := version(base.Packages, "libssl3")
	e.mustIngest("web-01", withProcesses(base))
	a := mapsOldSSL(model.WorkloadUnit)
	b := mapsOldSSL(model.WorkloadUnit)
	b.Unit, b.RestartNeeded[0].PID, b.RestartNeeded[0].Comm = "cron.service", 160, "cron"

	at = at.Add(time.Hour)
	s := withProcesses(e.snapshot(at), a) // u2: B starts after this scan
	s.Packages = setPackage(s.Packages, "libssl3", "3.0.99-1~deb12u1")
	e.mustIngest("web-01", s)
	for _, groups := range [][]model.ProcessGroup{{a, b}, {b}} { // u3; then A restarted
		at = at.Add(time.Hour)
		s = withProcesses(e.snapshot(at), groups...)
		s.Packages = setPackage(s.Packages, "libssl3", "3.0.99-1~deb12u2")
		e.mustIngest("web-01", s)
		if got := e.loaded("web-01")["libssl3:amd64"]; got.Version != u1 {
			t.Fatalf("%d processes left: %+v, want u1 %s", len(groups), got, u1)
		}
	}
	at = at.Add(time.Hour)
	s = withProcesses(e.snapshot(at))
	s.Packages = setPackage(s.Packages, "libssl3", "3.0.99-1~deb12u2")
	e.mustIngest("web-01", s)
	if got := e.loaded("web-01"); len(got) != 0 {
		t.Fatalf("both restarted: %+v", got)
	}
}
