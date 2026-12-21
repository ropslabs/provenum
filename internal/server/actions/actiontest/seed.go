// Package actiontest seeds a store with a small fleet whose snapshots go
// through ingest, the matcher and the action service like real ones, for
// tests of the API and the CLI.
package actiontest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/ingest"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Advisories of the fleet.
const (
	OpenSSLCVE = "CVE-2099-0042" // openssl, EPSS 0.62
	// Fixed and not affected without a finding: Debian's fix for openssl
	// (a backport to bookworm) is older than the installed version, and
	// bookworm was never affected by the other.
	OpenSSLBackport    = "CVE-2099-0101"
	OpenSSLBackportFix = "3.0.11-1~deb12u2"
	OpenSSLNotAffected = "CVE-2099-0102"
	PolkitCVE          = "CVE-2021-4034" // policykit-1, in CISA KEV
	EPSSDate           = "2026-12-07"
	OpenSSLFix         = "3.0.23-1~deb12u1"
	OpenSSLOld         = "3.0.22-1~deb12u2"
	PolkitFix          = "122-3+deb12u1"
	PolkitOld          = "122-3"
	PolkitSetID        = "/usr/bin/pkexec"
	// libxml2 has no fix in Debian: LibxmlKEV is in CISA KEV (on the
	// summary), LibxmlMinor is unimportant ("No fix yet" only).
	LibxmlKEV   = "CVE-2099-0666"
	LibxmlMinor = "CVE-2099-0777"
	// LibxmlUndetermined: Debian has not determined whether libxml2 is
	// affected, so the findings are unconfirmed.
	LibxmlUndetermined = "CVE-2099-0888"
	// LibxmlKEVMinor is in CISA KEV, but Debian rates it unimportant and
	// has no fix (like CVE-2026-123158 in OpenSSH): unconfirmed, not a
	// known exploited vulnerability without a fix (ADR 0010).
	LibxmlKEVMinor = "CVE-2099-0555"
	LibxmlOld      = "2.9.14+dfsg-1.3~deb12u1"
	// CISA's texts of the KEV entries.
	KEVAction = "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable."
	KEVNotes  = "https://security-tracker.debian.org/tracker/CVE-2099-0666"
)

// Fleet is what Seed created: host IDs by name.
type Fleet struct {
	Hosts map[string]string
}

// Seed creates four bookworm hosts and their actions:
//   - web-01: nginx uses libssl3, pkexec is setuid; the security repository
//     offers both fixes (package-upgrade policykit-1 P0, openssl P1);
//   - web-02: like web-01 but nothing runs (openssl P2 there);
//   - db-01: no security repository configured, so neither fix is installable
//     (apt-sources add-security P0);
//   - app-01: collector aptsources failed: both fixes are published but not
//     installable, and no action covers them (summary: not installable,
//     the polkit CVE as known exploited without a fix, a coverage gap).
//
// Every host has libxml2, with two advisories Debian has no fix for: one in
// KEV (on the summary), one unimportant ("No fix yet"); one Debian has not
// determined yet, and one in KEV that Debian rates unimportant (both
// unconfirmed).
func Seed(ctx context.Context, st *store.SQLite, now time.Time) (Fleet, error) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := func() time.Time { return now }
	fl := Fleet{Hosts: map[string]string{}}
	if err := feed(ctx, st, now, match.TrackerFeed, func(gen int64) error {
		return st.InsertDebianAdvisories(ctx, gen, []store.DebianAdvisory{
			{Release: "bookworm", Source: "openssl", Advisory: OpenSSLCVE, Status: "resolved", FixedVersion: OpenSSLFix, Urgency: "medium"},
			{Release: "bookworm", Source: "openssl", Advisory: OpenSSLBackport, Status: "resolved", FixedVersion: OpenSSLBackportFix, Urgency: "low"},
			{Release: "bookworm", Source: "openssl", Advisory: OpenSSLNotAffected, Status: "resolved", FixedVersion: "0", Urgency: "low"},
			{Release: "bookworm", Source: "policykit-1", Advisory: PolkitCVE, Status: "resolved", FixedVersion: PolkitFix, Urgency: "high"},
			{Release: "bookworm", Source: "libxml2", Advisory: LibxmlKEV, Status: "open", Urgency: "high"},
			{Release: "bookworm", Source: "libxml2", Advisory: LibxmlMinor, Status: "open", Urgency: "unimportant"},
			{Release: "bookworm", Source: "libxml2", Advisory: LibxmlUndetermined, Status: "undetermined"},
			{Release: "bookworm", Source: "libxml2", Advisory: LibxmlKEVMinor, Status: "open", Urgency: "unimportant"},
		})
	}, ""); err != nil {
		return fl, err
	}
	if err := feed(ctx, st, now, "kev", func(gen int64) error { return st.InsertKEV(ctx, gen, kevEntries()) }, ""); err != nil {
		return fl, err
	}
	if err := feed(ctx, st, now, "epss", func(gen int64) error {
		return st.InsertEPSS(ctx, gen, []store.EPSSScore{{CVE: OpenSSLCVE, EPSS: 0.62, Percentile: 0.97}, {CVE: PolkitCVE, EPSS: 0.85, Percentile: 0.99}})
	}, EPSSDate+"T00:00:00Z"); err != nil {
		return fl, err
	}

	in := ingest.New(st, log, ingest.Options{Now: clock})
	m, err := match.New(st, log, match.Options{Now: clock})
	if err != nil {
		return fl, fmt.Errorf("matcher: %w", err)
	}
	for _, h := range []struct {
		name      string
		nginx     bool
		security  bool
		aptFailed bool
	}{{"web-01", true, true, false}, {"web-02", false, true, false}, {"db-01", false, false, false}, {"app-01", false, true, true}} {
		id := "id-" + h.name
		fl.Hosts[h.name] = id
		host := store.Host{ID: id, Name: h.name, Address: h.name + ".example.test", Port: 22, User: "provenum",
			Mode: store.ModeSSHInstalled, KeyStatus: store.KeyPending, CreatedAt: now, UpdatedAt: now}
		if err := st.CreateHost(ctx, host, store.AuditEntry{Actor: "test", Action: "host.create", At: now}); err != nil {
			return fl, fmt.Errorf("host %s: %w", h.name, err)
		}
		raw, err := json.Marshal(snapshot(h.name, now, h.nginx, h.security, h.aptFailed))
		if err != nil {
			return fl, fmt.Errorf("snapshot: %w", err)
		}
		if _, err := in.Ingest(ctx, id, raw, now); err != nil {
			return fl, fmt.Errorf("ingest %s: %w", h.name, err)
		}
		run := store.ScanRun{HostID: id, Trigger: "manual", StartedAt: now, FinishedAt: now, Status: "ok"}
		if err := st.RecordScan(ctx, run, &store.Snapshot{HostID: id, CollectedAt: now, ReceivedAt: now, JSON: raw}); err != nil {
			return fl, fmt.Errorf("record %s: %w", h.name, err)
		}
		if _, err := m.Host(ctx, id); err != nil {
			return fl, fmt.Errorf("match %s: %w", h.name, err)
		}
	}
	svc := actions.New(st, log, actions.Options{Now: clock, Causes: actions.Causes{Fix: match.FixCause, Unconfirmed: match.UnconfirmedCause}})
	if _, err := svc.Recompute(ctx); err != nil {
		return fl, fmt.Errorf("actions: %w", err)
	}
	return fl, nil
}

// kevEntries are the fleet's CISA KEV entries.
func kevEntries() []store.KEVEntry {
	return []store.KEVEntry{
		{CVE: PolkitCVE, DateAdded: "2022-06-27", Name: "Polkit Out-of-Bounds Read and Write", RequiredAction: "Apply updates per vendor instructions."},
		{CVE: LibxmlKEV, DateAdded: "2099-01-15", DueDate: "2099-02-05", Ransomware: true, Name: "libxml2 Use-After-Free Vulnerability",
			RequiredAction: KEVAction, Notes: KEVNotes},
		{CVE: LibxmlKEVMinor, DateAdded: "2099-01-20", Name: "libxml2 Out-of-Bounds Read", RequiredAction: KEVAction}}
}

func feed(ctx context.Context, st *store.SQLite, now time.Time, name string, insert func(gen int64) error, dataDate string) error {
	gen, err := st.BeginFeedImport(ctx, name)
	if err != nil {
		return fmt.Errorf("feed %s: %w", name, err)
	}
	if err := insert(gen); err != nil {
		return fmt.Errorf("feed %s: %w", name, err)
	}
	fs := store.FeedState{Name: name, Gen: gen, LastAttempt: now, LastSuccess: now, LastChange: now, Records: 2, DataDate: dataDate}
	switch name {
	case match.TrackerFeed:
		fs.Releases = []string{"bookworm"}
	case feeds.UbuntuFeed:
		fs.Releases = []string{"20.04", "22.04", "24.04"}
	}
	if err := st.CommitFeedImport(ctx, fs, nil); err != nil {
		return fmt.Errorf("feed %s: %w", name, err)
	}
	return nil
}

func snapshot(name string, at time.Time, nginx, security, aptFailed bool) model.Snapshot {
	ok := func(n string) model.CollectorRun { return model.CollectorRun{Name: n, Status: model.StatusOK} }
	pkg := func(name, src, version string) model.Package {
		return model.Package{Name: name, Arch: "amd64", Version: version, SourceName: src, SourceVersion: version,
			Status: "installed", Want: "install"}
	}
	s := model.Snapshot{Schema: model.SnapshotSchemaVersion, CollectedAt: at,
		Agent:      model.Agent{Name: "provenum-collect", Version: "test", Root: true},
		Collectors: []model.CollectorRun{ok("osrelease"), ok("dpkg"), ok("aptsources"), ok("procmaps"), ok("privileged")},
		Host: &model.Host{Hostname: name, OS: &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm",
			PrettyName: "Debian GNU/Linux 12 (bookworm)"}},
		Packages: []model.Package{pkg("libssl3", "openssl", OpenSSLOld), pkg("pkexec", "policykit-1", PolkitOld), pkg("libxml2", "libxml2", LibxmlOld)},
		AptLists: []model.AptList{{ID: "main", Codename: "bookworm", ModifiedAt: at.Add(-time.Hour)}},
		AptSources: []model.AptSource{{File: "/etc/apt/sources.list.d/debian.sources", Types: []string{"deb"},
			Suites: []string{"bookworm", "bookworm-updates"}, Components: []string{"main"}}},
		Available: []model.AvailablePackage{
			{Name: "libssl3", Arch: "amd64", Versions: []model.AvailableVersion{{Version: OpenSSLOld, Lists: []string{"main"}}}},
			{Name: "pkexec", Arch: "amd64", Versions: []model.AvailableVersion{{Version: PolkitOld, Lists: []string{"main"}}}},
		},
		Processes:       []model.ProcessGroup{},
		PrivilegedFiles: []model.PrivilegedFile{{Path: PolkitSetID, Package: "pkexec:amd64", Mode: "4755"}},
	}
	if security {
		s.AptLists = append(s.AptLists, model.AptList{ID: "security", Codename: "bookworm-security", ModifiedAt: at.Add(-time.Hour)})
		s.AptSources = append(s.AptSources, model.AptSource{File: "/etc/apt/sources.list.d/debian.sources", Types: []string{"deb"},
			Suites: []string{"bookworm-security"}, Components: []string{"main"}})
		s.Available = []model.AvailablePackage{
			{Name: "libssl3", Arch: "amd64", Versions: []model.AvailableVersion{{Version: OpenSSLFix, Lists: []string{"security"}}}},
			{Name: "pkexec", Arch: "amd64", Versions: []model.AvailableVersion{{Version: PolkitFix, Lists: []string{"security"}}}},
		}
	}
	if aptFailed {
		s.Collectors[2] = model.CollectorRun{Name: "aptsources", Status: model.StatusFailed, Error: "open /var/lib/apt/lists: permission denied"}
		s.AptLists, s.AptSources, s.Available = nil, nil, nil
	}
	if nginx {
		s.Processes = []model.ProcessGroup{{Kind: model.WorkloadUnit, Unit: "nginx.service", Processes: 2, PackageIndex: "ok",
			InUse: []model.InUsePackage{{Package: "libssl3:amd64", Files: []string{"/usr/lib/x86_64-linux-gnu/libssl.so.3"}}}}}
	}
	return s
}

// SeedSecuritySupport imports rows as the debian-security-support list,
// matches the fleet's hosts again and recomputes the actions and the
// overview.
func SeedSecuritySupport(ctx context.Context, st *store.SQLite, now time.Time, fl Fleet, rows ...store.SecuritySupport) error {
	if err := feed(ctx, st, now, feeds.SecuritySupportFeed, func(gen int64) error {
		return st.InsertSecuritySupport(ctx, gen, rows)
	}, ""); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m, err := match.New(st, log, match.Options{Now: func() time.Time { return now }})
	if err != nil {
		return fmt.Errorf("matcher: %w", err)
	}
	for _, id := range fl.Hosts {
		if _, err := m.Host(ctx, id); err != nil {
			return fmt.Errorf("match %s: %w", id, err)
		}
	}
	svc := actions.New(st, log, actions.Options{Now: func() time.Time { return now },
		Causes: actions.Causes{Fix: match.FixCause, Unconfirmed: match.UnconfirmedCause}})
	if _, err := svc.Recompute(ctx); err != nil {
		return fmt.Errorf("actions: %w", err)
	}
	return nil
}

// SeedContainers scans web-02 again with two bookworm containers that
// hold the old pkexec (policykit-1, in CISA KEV, fixed in Debian): "app"
// runs (a P0 image-refresh: its image was pulled from a registry), "old"
// has exited (none); app's image declares PHP_VERSION 8.3.10. It matches
// the host and recomputes the actions and the overview.
func SeedContainers(ctx context.Context, st *store.SQLite, now time.Time, fl Fleet) error {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := func() time.Time { return now }
	id := fl.Hosts["web-02"]
	s := snapshot("web-02", now, false, true, false)
	s.Collectors = append(s.Collectors, model.CollectorRun{Name: "containers.docker", Status: model.StatusOK},
		model.CollectorRun{Name: "containerpkgs", Status: model.StatusOK})
	bookworm := &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm"}
	pkexec := model.Package{Name: "pkexec", Arch: "amd64", Version: PolkitOld, SourceName: "policykit-1", SourceVersion: PolkitOld,
		Status: "installed", Want: "install"}
	imageMeta := map[string][]model.ImageMeta{"app": {{Kind: model.ImageMetaEnv, Key: "PHP_VERSION", Value: "8.3.10"}}}
	for _, c := range []struct{ id, name, state string }{{"c1", "app", "running"}, {"c2", "old", "exited"}} {
		s.Containers = append(s.Containers, model.Container{ID: c.id, Name: c.name, Runtime: "docker", Image: c.name + ":1.0",
			ImageID: "sha256:" + c.id, RepoDigests: []string{c.name + "@sha256:" + strings.Repeat(c.id, 32)}, State: c.state,
			ImageMeta: imageMeta[c.name],
			Inventory: &model.ContainerInventory{Status: model.StatusOK, OS: bookworm, Packages: []model.Package{pkexec}}})
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	if _, err := ingest.New(st, log, ingest.Options{Now: clock}).Ingest(ctx, id, raw, now); err != nil {
		return fmt.Errorf("ingest web-02: %w", err)
	}
	m, err := match.New(st, log, match.Options{Now: clock})
	if err != nil {
		return fmt.Errorf("matcher: %w", err)
	}
	if _, err := m.Host(ctx, id); err != nil {
		return fmt.Errorf("match web-02: %w", err)
	}
	svc := actions.New(st, log, actions.Options{Now: clock, Causes: actions.Causes{Fix: match.FixCause, Unconfirmed: match.UnconfirmedCause}})
	if _, err := svc.Recompute(ctx); err != nil {
		return fmt.Errorf("actions: %w", err)
	}
	return nil
}

// Advisories only Ubuntu Pro fixes in Ubuntu 20.04 (SeedUbuntuPro):
// ProKEV in curl is in CISA KEV; ProWatched in libssh is on the watchlist
// (package libssh). Ubuntu 22.04 fixes ProKEV and does not list
// ProWatched; 24.04 fixes ProKEV and lists ProWatched without a fix.
const (
	ProKEV     = "CVE-2099-0901"
	ProWatched = "CVE-2099-0902"
)

// SeedUbuntuPro scans app-01 again with two running Ubuntu 20.04
// containers from pulled images that hold fixes only Ubuntu Pro has:
// "edge" (ubuntu:20.04, curl, ProKEV) and "api" (api:1.0, libssh,
// ProWatched). It imports Canonical's and endoflife.date's data, adds
// ProKEV to CISA KEV and libssh to the watchlist, matches the host and
// recomputes the actions and the overview.
func SeedUbuntuPro(ctx context.Context, st *store.SQLite, now time.Time, fl Fleet) error {
	if err := feed(ctx, st, now, feeds.UbuntuFeed, func(gen int64) error {
		return st.InsertUbuntuAdvisories(ctx, gen, []store.UbuntuAdvisory{
			{Release: "20.04", Source: "curl", Advisory: ProKEV, Pro: true, FixedVersion: "7.68.0-1ubuntu2.25+esm1", Priority: "medium"},
			{Release: "20.04", Source: "libssh", Advisory: ProWatched, Pro: true, FixedVersion: "0.9.3-2ubuntu2.5+esm1", Priority: "medium"},
			{Release: "22.04", Source: "curl", Advisory: ProKEV, FixedVersion: "7.81.0-1ubuntu1.20", Priority: "medium"},
			{Release: "24.04", Source: "curl", Advisory: ProKEV, FixedVersion: "8.5.0-2ubuntu10.6", Priority: "medium"},
			{Release: "24.04", Source: "libssh", Advisory: ProWatched, Priority: "medium"},
		})
	}, ""); err != nil {
		return err
	}
	if err := feed(ctx, st, now, feeds.EOLFeed, func(gen int64) error {
		return st.InsertEOLReleases(ctx, gen, []store.EOLRelease{
			{Product: "ubuntu", Release: "24.04", LTS: true, EOLFrom: "2029-05-31"},
			{Product: "ubuntu", Release: "22.04", LTS: true, EOLFrom: "2027-06-01"},
			{Product: "ubuntu", Release: "20.04", LTS: true, EOLFrom: "2025-05-31", EOL: true},
		})
	}, ""); err != nil {
		return err
	}
	if err := feed(ctx, st, now, "kev", func(gen int64) error {
		return st.InsertKEV(ctx, gen, append(kevEntries(), store.KEVEntry{CVE: ProKEV, DateAdded: "2099-02-01",
			Name: "curl Heap Overflow", RequiredAction: KEVAction}))
	}, ""); err != nil {
		return err
	}
	if _, err := st.AddWatch(ctx, store.WatchEntry{Kind: store.WatchPackage, Value: "libssh", AddedBy: "test", AddedAt: now},
		func(e store.WatchEntry) store.AuditEntry {
			return store.AuditEntry{Actor: "test", Action: "watchlist.add", Target: e.Value, At: now}
		}); err != nil {
		return fmt.Errorf("watchlist: %w", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := func() time.Time { return now }
	id := fl.Hosts["app-01"]
	s := snapshot("app-01", now, false, true, true)
	s.Collectors = append(s.Collectors, model.CollectorRun{Name: "containers.docker", Status: model.StatusOK},
		model.CollectorRun{Name: "containerpkgs", Status: model.StatusOK})
	focal := &model.OSRelease{ID: "ubuntu", VersionID: "20.04", VersionCodename: "focal"}
	pkg := func(name, version string) model.Package {
		return model.Package{Name: name, Arch: "amd64", Version: version, SourceName: name, SourceVersion: version,
			Status: "installed", Want: "install"}
	}
	for _, c := range []struct {
		id, name, image, repo string
		pkg                   model.Package
	}{
		{"e1", "edge", "ubuntu:20.04", "ubuntu", pkg("curl", "7.68.0-1ubuntu2.24")},
		{"a1", "api", "api:1.0", "api", pkg("libssh", "0.9.3-2ubuntu2.4")},
	} {
		s.Containers = append(s.Containers, model.Container{ID: c.id, Name: c.name, Runtime: "docker", Image: c.image,
			ImageID: "sha256:" + strings.Repeat(c.id, 32), RepoDigests: []string{c.repo + "@sha256:" + strings.Repeat(c.id, 32)},
			State: "running", Inventory: &model.ContainerInventory{Status: model.StatusOK, OS: focal, Packages: []model.Package{c.pkg}}})
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	if _, err := ingest.New(st, log, ingest.Options{Now: clock}).Ingest(ctx, id, raw, now); err != nil {
		return fmt.Errorf("ingest app-01: %w", err)
	}
	m, err := match.New(st, log, match.Options{Now: clock})
	if err != nil {
		return fmt.Errorf("matcher: %w", err)
	}
	if _, err := m.Host(ctx, id); err != nil {
		return fmt.Errorf("match app-01: %w", err)
	}
	svc := actions.New(st, log, actions.Options{Now: clock, Causes: actions.Causes{Fix: match.FixCause, Unconfirmed: match.UnconfirmedCause}})
	if _, err := svc.Recompute(ctx); err != nil {
		return fmt.Errorf("actions: %w", err)
	}
	return nil
}
