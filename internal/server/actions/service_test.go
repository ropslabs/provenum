package actions

import (
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/ingest"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// e2e: a host is scanned, matched, and its actions computed and stored,
// as in the server.
type e2e struct {
	t   *testing.T
	st  *store.SQLite
	in  *ingest.Ingester
	m   *match.Service
	a   *Service
	now time.Time
	// noSecurity: the next scan has no bookworm-security list and source;
	// noLists: no lists at all, the sources unchanged.
	noSecurity, noLists bool
	// containers: the containers of the next scans.
	containers []model.Container
	// matched: the groups the matcher reported last.
	matched []store.Group
}

func newE2E(t *testing.T) *e2e {
	t.Helper()
	st, err := store.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := &e2e{t: t, st: st, now: now}
	clock := func() time.Time { return e.now }
	e.in = ingest.New(st, quiet, ingest.Options{Now: clock})
	e.a = New(st, quiet, Options{Now: clock, Policy: Policy{StaleAfter: map[string]time.Duration{kevFeed: 48 * time.Hour, epssFeed: 72 * time.Hour}}})
	matched := func(hostID string, groups []store.Group) { e.matched = groups; e.a.Matched(hostID, groups) }
	if e.m, err = match.New(st, quiet, match.Options{Now: clock, Matched: matched}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *e2e) host(name string) string {
	e.t.Helper()
	h := store.Host{ID: "id-" + name, Name: name, Address: name, Port: 22, User: "provenum", Mode: store.ModeSSHInstalled,
		KeyStatus: store.KeyPending, CreatedAt: e.now, UpdatedAt: e.now}
	if err := e.st.CreateHost(e.t.Context(), h, store.AuditEntry{Actor: "t", Action: "host.create"}); err != nil {
		e.t.Fatal(err)
	}
	return h.ID
}

// scan ingests a bookworm snapshot where nginx.service uses libssl3, and
// matches the host.
func (e *e2e) scan(hostID, version string, processes []model.ProcessGroup) {
	e.t.Helper()
	e.now = e.now.Add(time.Minute)
	ok := func(n string) model.CollectorRun { return model.CollectorRun{Name: n, Status: model.StatusOK} }
	snap := model.Snapshot{Schema: model.SnapshotSchemaVersion, CollectedAt: e.now,
		Agent:      model.Agent{Name: "provenum-collect", Version: "test", Root: true},
		Collectors: []model.CollectorRun{ok("osrelease"), ok("dpkg"), ok("aptsources"), ok("procmaps"), ok("privileged")},
		Host: &model.Host{Hostname: hostID, OS: &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm",
			PrettyName: "Debian GNU/Linux 12 (bookworm)"}},
		Packages: []model.Package{{Name: "libssl3", Arch: "amd64", Version: version, SourceName: "openssl", SourceVersion: version,
			Status: "installed", Want: "install"}},
		AptLists: []model.AptList{
			{ID: "main", Codename: "bookworm", ModifiedAt: e.now.Add(-time.Hour)},
			{ID: "security", Codename: "bookworm-security", ModifiedAt: e.now.Add(-time.Hour)},
		},
		Available: []model.AvailablePackage{{Name: "libssl3", Arch: "amd64", Versions: []model.AvailableVersion{
			{Version: "3.0.23-1~deb12u1", Lists: []string{"security"}}}}},
		Processes:       processes,
		PrivilegedFiles: []model.PrivilegedFile{},
	}
	snap.AptSources = []model.AptSource{
		{File: "/etc/apt/sources.list.d/debian.sources", Types: []string{"deb"}, Suites: []string{"bookworm", "bookworm-updates"}},
		{File: "/etc/apt/sources.list.d/debian.sources", Types: []string{"deb"}, Suites: []string{"bookworm-security"}},
	}
	if e.noSecurity {
		snap.AptLists, snap.Available, snap.AptSources = snap.AptLists[:1], nil, snap.AptSources[:1]
	}
	if e.noLists {
		snap.AptLists, snap.Available = nil, nil
	}
	if e.containers != nil {
		snap.Collectors = append(snap.Collectors, ok("containers.docker"), ok("containerpkgs"))
		snap.Containers = e.containers
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.in.Ingest(e.t.Context(), hostID, raw, e.now); err != nil {
		e.t.Fatal(err)
	}
	run := store.ScanRun{HostID: hostID, Trigger: "manual", StartedAt: e.now, FinishedAt: e.now, Status: "ok"}
	if err := e.st.RecordScan(e.t.Context(), run, &store.Snapshot{HostID: hostID, CollectedAt: e.now, ReceivedAt: e.now, JSON: raw}); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.m.Host(e.t.Context(), hostID); err != nil {
		e.t.Fatal(err)
	}
}

func (e *e2e) feed(name string, insert func(gen int64) error, records int64, dataDate string) {
	e.t.Helper()
	ctx := e.t.Context()
	gen, err := e.st.BeginFeedImport(ctx, name)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := insert(gen); err != nil {
		e.t.Fatal(err)
	}
	st := store.FeedState{Name: name, Gen: gen, LastAttempt: e.now, LastSuccess: e.now, LastChange: e.now, Records: records,
		DataDate: dataDate}
	switch name {
	case match.TrackerFeed:
		st.Releases = []string{"bookworm"}
	case feeds.UbuntuFeed:
		st.Releases = []string{"20.04", "22.04", "24.04"}
	}
	if err := e.st.CommitFeedImport(ctx, st, nil); err != nil {
		e.t.Fatal(err)
	}
}

func (e *e2e) recompute() store.ActionChanges {
	e.t.Helper()
	ch, err := e.a.Recompute(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return ch
}

func (e *e2e) actions() map[string]store.Action {
	e.t.Helper()
	as, err := e.st.Actions(e.t.Context(), false)
	if err != nil {
		e.t.Fatal(err)
	}
	return byKey(as)
}

func TestServiceEndToEnd(t *testing.T) {
	e := newE2E(t)
	ctx := t.Context()
	e.feed(match.TrackerFeed, func(gen int64) error {
		return e.st.InsertDebianAdvisories(ctx, gen, []store.DebianAdvisory{{Release: "bookworm", Source: "openssl",
			Advisory: "CVE-2099-0042", Status: "resolved", FixedVersion: "3.0.23-1~deb12u1", Urgency: "medium"}})
	}, 1, "")
	web := e.host("web-01")
	db := e.host("db-01")
	nginx := []model.ProcessGroup{{Kind: model.WorkloadUnit, Unit: "nginx.service", Processes: 2, PackageIndex: "ok",
		InUse: []model.InUsePackage{{Package: "libssl3:amd64", Files: []string{"/usr/lib/x86_64-linux-gnu/libssl.so.3"}}}}}
	e.scan(web, "3.0.22-1~deb12u2", nginx)
	e.scan(db, "3.0.22-1~deb12u2", nil)

	// Without KEV and EPSS data: P2, with notes.
	if ch := e.recompute(); ch.Opened != 1 {
		t.Fatalf("first: %+v", ch)
	}
	key := "package-upgrade:Debian:bookworm:openssl"
	a := e.actions()[key]
	if a.Priority != P2 || len(a.Targets) != 2 || a.InUse != 1 || a.Title != "Upgrade openssl · 2 Debian bookworm hosts" || a.Effect != "closes 1 CVE" {
		t.Fatalf("action %+v", a)
	}
	if n := len(a.Reasons); n < 2 || a.Reasons[n-2] != "no CISA KEV data yet: priority without it" || a.Reasons[n-1] != "no EPSS data yet: priority without it" {
		t.Errorf("reasons %q", a.Reasons)
	}
	id := a.ID

	// EPSS arrives: P1 because nginx uses it on web-01; not in use on db-01:
	// routine, lowered to P3 (ADR 0015).
	e.feed(epssFeed, func(gen int64) error {
		return e.st.InsertEPSS(ctx, gen, []store.EPSSScore{{CVE: "CVE-2099-0042", EPSS: 0.62, Percentile: 0.97}})
	}, 1, "2026-12-07T12:00:35Z")
	if ch := e.recompute(); ch.Changed != 1 {
		t.Fatalf("after EPSS: %+v", ch)
	}
	a = e.actions()[key]
	if a.ID != id || a.Priority != P1 || a.Targets[0].HostID != web || a.Targets[0].Priority != P1 || a.Targets[1].Priority != P3 {
		t.Fatalf("after EPSS: %+v", a)
	}
	if a.Reasons[0] != "EPSS 0.62 (2026-12-07), alert threshold 0.50; Debian urgency: medium (1 of 2 hosts)" {
		t.Errorf("reasons %q", a.Reasons)
	}

	// KEV: P0 on every host, used or not.
	e.feed(kevFeed, func(gen int64) error {
		return e.st.InsertKEV(ctx, gen, []store.KEVEntry{{CVE: "CVE-2099-0042", DateAdded: "2026-12-01"}})
	}, 1, "")
	e.recompute()
	a = e.actions()[key]
	if a.Priority != P0 || a.Targets[0].Priority != P0 || a.Targets[1].Priority != P0 {
		t.Fatalf("after KEV: %+v", a)
	}

	// web-01 upgraded, nginx still runs the old library: a P0 restart.
	e.scan(web, "3.0.23-1~deb12u1", []model.ProcessGroup{{Kind: model.WorkloadUnit, Unit: "nginx.service", Processes: 2,
		PackageIndex: "ok", RestartNeeded: []model.RestartNeeded{{PID: 812, Comm: "nginx",
			DeletedFiles: []model.DeletedFile{{Path: "/usr/lib/x86_64-linux-gnu/libssl.so.3", Package: "libssl3:amd64"}}}}}})
	e.recompute()
	as := e.actions()
	if r := as["service-restart:"+web]; r.Priority != P0 || r.Title != "Restart nginx.service · web-01" {
		t.Errorf("restart: %+v", r)
	}
	if u := as[key]; len(u.Targets) != 1 || u.Targets[0].HostID != db {
		t.Errorf("upgrade without web-01: %+v", u)
	}

	// Restarted; db-01 archived: nothing is left.
	e.scan(web, "3.0.23-1~deb12u1", nil)
	if _, err := e.st.ArchiveHost(ctx, "db-01", store.AuditEntry{Actor: "t", Action: "host.archive", At: e.now}); err != nil {
		t.Fatal(err)
	}
	if ch := e.recompute(); ch.Closed != 2 {
		t.Fatalf("closed: %+v", ch)
	}
	if as := e.actions(); len(as) != 0 {
		t.Errorf("left: %+v", as)
	}
	closed, err := e.st.ActionByID(ctx, id)
	if err != nil || closed.Status != store.ActionClosed {
		t.Errorf("%+v %v", closed, err)
	}
}

// A host without the security repository: an apt-sources action that
// closes when the repository is added, and the upgrade it unblocks.
func TestServiceAptSources(t *testing.T) {
	e := newE2E(t)
	ctx := t.Context()
	e.feed(match.TrackerFeed, func(gen int64) error {
		return e.st.InsertDebianAdvisories(ctx, gen, []store.DebianAdvisory{{Release: "bookworm", Source: "openssl",
			Advisory: "CVE-2099-0042", Status: "resolved", FixedVersion: "3.0.23-1~deb12u1", Urgency: "high"}})
	}, 1, "")
	web := e.host("web-01")
	nginx := []model.ProcessGroup{{Kind: model.WorkloadUnit, Unit: "nginx.service", Processes: 2, PackageIndex: "ok",
		InUse: []model.InUsePackage{{Package: "libssl3:amd64", Files: []string{"/usr/lib/x86_64-linux-gnu/libssl.so.3"}}}}}
	e.noSecurity = true
	e.scan(web, "3.0.22-1~deb12u2", nginx)
	if ch := e.recompute(); ch.Opened != 1 {
		t.Fatalf("opened: %+v", ch)
	}
	key := "apt-sources:add-security:" + web
	a, ok := e.actions()[key]
	// Debian urgency high alone no longer raises to P1 (ADR 0015): routine.
	if !ok || a.Kind != store.ActionAptSources || a.Variant != store.AptAddSecurity || a.Priority != P2 ||
		a.Title != "Add security repository bookworm-security · web-01" || a.Effect != "1 fix waiting" {
		t.Fatalf("apt-sources: %+v", a)
	}
	if a.Reasons[0] != "security repository not configured (no source for bookworm-security)" {
		t.Errorf("reasons %q", a.Reasons)
	}
	stored, err := e.st.ActionByID(ctx, a.ID)
	if err != nil || stored.Variant != store.AptAddSecurity {
		t.Errorf("stored %+v %v", stored, err)
	}

	// Repository added: the apt-sources action closes, the upgrade opens.
	e.noSecurity = false
	e.scan(web, "3.0.22-1~deb12u2", nginx)
	if ch := e.recompute(); ch.Opened != 1 || ch.Closed != 1 {
		t.Fatalf("after adding the repository: %+v", ch)
	}
	as := e.actions()
	if _, ok := as[key]; ok {
		t.Errorf("apt-sources still open")
	}
	if u := as["package-upgrade:Debian:bookworm:openssl"]; u.Priority != P2 {
		t.Errorf("upgrade %+v", u)
	}
}

// Lists removed after installing (as in container images), the sources
// fine: apt update is the fix, not adding the repository.
func TestServiceAptSourcesNoLists(t *testing.T) {
	e := newE2E(t)
	ctx := t.Context()
	e.feed(match.TrackerFeed, func(gen int64) error {
		return e.st.InsertDebianAdvisories(ctx, gen, []store.DebianAdvisory{{Release: "bookworm", Source: "openssl",
			Advisory: "CVE-2099-0042", Status: "resolved", FixedVersion: "3.0.23-1~deb12u1", Urgency: "medium"}})
	}, 1, "")
	web := e.host("web-01")
	e.noLists = true
	e.scan(web, "3.0.22-1~deb12u2", nil)
	e.recompute()
	as := e.actions()
	if len(as) != 1 {
		t.Fatalf("actions %+v", as)
	}
	a, ok := as["apt-sources:refresh:"+web]
	if !ok || a.Title != "Refresh package lists · web-01" || a.Effect != "1 fix waiting" ||
		a.Reasons[0] != "no package lists for bookworm (apt update has not run, or the lists were removed)" {
		t.Errorf("refresh %+v", a)
	}
}

// flush recomputes what the matcher reported, and checks that a full
// recompute by a new service (as after a restart) changes nothing: not an
// action, not the overview.
func (e *e2e) flush() store.ActionChanges {
	e.t.Helper()
	ctx := e.t.Context()
	ch, err := e.a.Flush(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	before, _, err := e.st.Overview(ctx, true)
	if err != nil {
		e.t.Fatal(err)
	}
	full := New(e.st, quiet, e.a.o)
	if fch, err := full.Recompute(ctx); err != nil || fch != (store.ActionChanges{}) {
		e.t.Fatalf("a full recompute after the incremental one changed %+v (%v)", fch, err)
	}
	after, _, err := e.st.Overview(ctx, true)
	if err != nil {
		e.t.Fatal(err)
	}
	if string(before) != string(after) {
		e.t.Fatalf("overview differs from a full recompute:\nincremental %s\nfull        %s", before, after)
	}
	return ch
}

// Only what a match changed is recomputed, with the same result as a full
// recompute (ADR 0013, amendment of 2026-12-10).
func TestServiceIncremental(t *testing.T) {
	e := newE2E(t)
	ctx := t.Context()
	e.feed(match.TrackerFeed, func(gen int64) error {
		return e.st.InsertDebianAdvisories(ctx, gen, []store.DebianAdvisory{
			{Release: "bookworm", Source: "openssl", Advisory: "CVE-2099-0042", Status: "resolved", FixedVersion: "3.0.23-1~deb12u1", Urgency: "medium"},
			{Release: "bookworm", Source: "openssl", Advisory: "CVE-2099-0043", Status: "open", Urgency: "low"},
		})
	}, 2, "")
	web, db := e.host("web-01"), e.host("db-01")
	e.scan(web, "3.0.22-1~deb12u2", nil)
	e.scan(db, "3.0.22-1~deb12u2", nil)
	if ch := e.flush(); ch.Opened != 1 {
		t.Fatalf("first: %+v", ch)
	}
	openssl := []store.Group{{Ecosystem: "Debian:bookworm", Source: "openssl"}}

	// Unchanged rescan: nothing to recompute.
	e.scan(db, "3.0.22-1~deb12u2", nil)
	if len(e.matched) != 0 {
		t.Errorf("unchanged rescan reported %v", e.matched)
	}
	if ch := e.flush(); ch != (store.ActionChanges{}) {
		t.Errorf("unchanged: %+v", ch)
	}

	// web-01 upgraded, nginx still runs the old library: the upgrade loses
	// a target, a restart opens.
	e.scan(web, "3.0.23-1~deb12u1", []model.ProcessGroup{{Kind: model.WorkloadUnit, Unit: "nginx.service", Processes: 2,
		PackageIndex: "ok", RestartNeeded: []model.RestartNeeded{{PID: 812, Comm: "nginx",
			DeletedFiles: []model.DeletedFile{{Path: "/usr/lib/x86_64-linux-gnu/libssl.so.3", Package: "libssl3:amd64"}}}}}})
	if !slices.Equal(e.matched, openssl) {
		t.Errorf("reported %v", e.matched)
	}
	if ch := e.flush(); ch.Opened != 1 || ch.Changed != 1 {
		t.Errorf("upgraded: %+v", ch)
	}
	if as := e.actions(); len(as["package-upgrade:Debian:bookworm:openssl"].Targets) != 1 || as["service-restart:"+web].Key == "" {
		t.Errorf("actions %+v", as)
	}

	// Restarted: the restart closes; db-01 upgraded too: the upgrade closes.
	e.scan(web, "3.0.23-1~deb12u1", nil)
	e.scan(db, "3.0.23-1~deb12u1", nil)
	if ch := e.flush(); ch.Closed != 2 {
		t.Errorf("restarted and upgraded: %+v", ch)
	}
	o, _, ok, err := LoadOverview(ctx, e.st, true)
	if err != nil || !ok || len(o.Overview.NoFix) != 1 || len(o.Overview.NoFix[0].Hosts) != 2 || o.Actions.Open != 0 {
		t.Errorf("overview %+v %v %v", o, ok, err)
	}
}

// TestServiceWatchlist: watching a package makes its upgrade an alert on
// every host, with the entry in the stored overview; removing it makes it
// routine again (ADR 0015).
func TestServiceWatchlist(t *testing.T) {
	e := newE2E(t)
	ctx := t.Context()
	e.feed(match.TrackerFeed, func(gen int64) error {
		return e.st.InsertDebianAdvisories(ctx, gen, []store.DebianAdvisory{{Release: "bookworm", Source: "openssl",
			Advisory: "CVE-2099-0042", Status: "resolved", FixedVersion: "3.0.23-1~deb12u1", Urgency: "medium"}})
	}, 1, "")
	web := e.host("web-01")
	e.scan(web, "3.0.22-1~deb12u2", nil)
	e.recompute()
	key := "package-upgrade:Debian:bookworm:openssl"
	if a := e.actions()[key]; a.Priority != P3 {
		t.Fatalf("not watched, not in use: P%d, want P3", a.Priority)
	}

	audit := func(store.WatchEntry) store.AuditEntry {
		return store.AuditEntry{Actor: "t", Action: "watchlist.add"}
	}
	w, err := e.st.AddWatch(ctx, store.WatchEntry{Kind: store.WatchBinary, Value: "libssl3", AddedBy: "t", AddedAt: e.now}, audit)
	if err != nil {
		t.Fatal(err)
	}
	e.a.Changed()
	if ch := e.flush(); ch.Changed != 1 {
		t.Fatalf("after watching: %+v", ch)
	}
	a := e.actions()[key]
	if a.Priority != P1 || a.Reasons[0] != "on the watchlist: binary package libssl3" {
		t.Fatalf("watched: P%d %q", a.Priority, a.Reasons)
	}
	stored, _, _, err := LoadOverview(ctx, e.st, false)
	if err != nil {
		t.Fatal(err)
	}
	if ws := stored.Overview.Watched; len(ws) != 1 || ws[0].Entry.ID != w.ID || ws[0].Action != 1 || ws[0].WithoutAction() {
		t.Errorf("stored watched: %+v", ws)
	}

	if _, err := e.st.RemoveWatch(ctx, w.ID, audit); err != nil {
		t.Fatal(err)
	}
	e.a.Changed()
	e.flush()
	if a := e.actions()[key]; a.Priority != P3 {
		t.Errorf("after removing: P%d, want P3", a.Priority)
	}
}
