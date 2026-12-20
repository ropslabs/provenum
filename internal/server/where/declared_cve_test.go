package where

import (
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/ingest"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// TestSearchCVEDeclared: a CVE search lists the versions containers'
// images declare for the CVE's software, so that no second search is
// needed (found in the M4 step 2 drill on the demo), and the answer never
// calls them "no action needed".
func TestSearchCVEDeclared(t *testing.T) {
	ctx := t.Context()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	const (
		phpCVE   = "CVE-2099-2001"
		javaCVE  = "CVE-2099-2002"
		nginxCVE = "CVE-2099-2003"
		zlibCVE  = "CVE-2099-2004"
	)
	gen, err := st.BeginFeedImport(ctx, match.TrackerFeed)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertDebianAdvisories(ctx, gen, []store.DebianAdvisory{
		{Release: "bookworm", Source: "php8.2", Advisory: phpCVE, Status: "resolved", FixedVersion: "8.2.29-1~deb12u1", Urgency: "high"},
		{Release: "trixie", Source: "php8.4", Advisory: phpCVE, Status: "resolved", FixedVersion: "8.4.11-1", Urgency: "high"},
		{Release: "bookworm", Source: "openjdk-17", Advisory: javaCVE, Status: "resolved", FixedVersion: "17.0.17+10-1~deb12u1"},
		{Release: "bookworm", Source: "nginx", Advisory: nginxCVE, Status: "resolved", FixedVersion: "1.22.1-9+deb12u3"},
		{Release: "bookworm", Source: "zlib", Advisory: zlibCVE, Status: "resolved", FixedVersion: "1:1.2.13.dfsg-1"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CommitFeedImport(ctx, store.FeedState{Name: match.TrackerFeed, Gen: gen, LastAttempt: now, LastSuccess: now,
		LastChange: now, Records: 5, Releases: []string{"bookworm", "trixie"}}, nil); err != nil {
		t.Fatal(err)
	}

	h := store.Host{ID: "id-docker-01", Name: "docker-01", Address: "docker-01.example.test", Port: 22, User: "provenum",
		Mode: store.ModeSSHInstalled, KeyStatus: store.KeyPending, CreatedAt: now, UpdatedAt: now}
	if err := st.CreateHost(ctx, h, store.AuditEntry{Actor: "test", Action: "host.create", At: now}); err != nil {
		t.Fatal(err)
	}
	ok := func(n string) model.CollectorRun { return model.CollectorRun{Name: n, Status: model.StatusOK} }
	env := func(k, v string) model.ImageMeta { return model.ImageMeta{Kind: model.ImageMetaEnv, Key: k, Value: v} }
	pkg := func(name, src, version string) model.Package {
		return model.Package{Name: name, Arch: "amd64", Version: version, SourceName: src, SourceVersion: version, Status: "installed"}
	}
	inv := func(pkgs ...model.Package) *model.ContainerInventory {
		return &model.ContainerInventory{Status: model.StatusOK, OS: &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm"},
			Packages: pkgs}
	}
	zlib := pkg("zlib1g", "zlib", "1:1.2.13.dfsg-1")
	snap := model.Snapshot{Schema: model.SnapshotSchemaVersion, CollectedAt: now,
		Agent:      model.Agent{Name: "provenum-collect", Version: "test", Root: true},
		Collectors: []model.CollectorRun{ok("osrelease"), ok("dpkg"), ok("containers.docker"), ok("containerpkgs")},
		Host: &model.Host{Hostname: "docker-01", OS: &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm",
			PrettyName: "Debian GNU/Linux 12 (bookworm)"}},
		Packages: []model.Package{zlib},
		Containers: []model.Container{
			{ID: "d1", Name: "app", Runtime: "docker", Image: "php:8.3.37-apache", ImageID: "sha256:1111", State: "running",
				ImageMeta: []model.ImageMeta{env("PHP_VERSION", "8.3.37")}, Inventory: inv(zlib)},
			{ID: "d2", Name: "legacy", Runtime: "docker", Image: "php:8.1-fpm", ImageID: "sha256:2222", State: "exited",
				ImageMeta: []model.ImageMeta{env("PHP_VERSION", "8.1.31")}, Inventory: inv(zlib)},
			{ID: "d3", Name: "worker", Runtime: "docker", Image: "eclipse-temurin:21-jre", ImageID: "sha256:3333", State: "running",
				ImageMeta: []model.ImageMeta{env("JAVA_VERSION", "jdk-21.0.13+11")}, Inventory: inv(zlib)},
			{ID: "d4", Name: "proxy", Runtime: "docker", Image: "nginx:1.30.4", ImageID: "sha256:4444", State: "running",
				ImageMeta: []model.ImageMeta{env("NGINX_VERSION", "1.30.4")}, Inventory: inv(zlib, pkg("nginx", "nginx", "1.30.4-1~bookworm"))},
		},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := func() time.Time { return now }
	if _, err := ingest.New(st, log, ingest.Options{Now: clock}).Ingest(ctx, h.ID, raw, now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordScan(ctx, store.ScanRun{HostID: h.ID, Trigger: "manual", StartedAt: now, FinishedAt: now, Status: "ok"},
		&store.Snapshot{HostID: h.ID, CollectedAt: now, ReceivedAt: now, JSON: raw}); err != nil {
		t.Fatal(err)
	}
	m, err := match.New(st, log, match.Options{Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Host(ctx, h.ID); err != nil {
		t.Fatal(err)
	}

	// declared renders the groups as "Name [sources]: container version".
	declared := func(r Result) []string {
		var out []string
		for _, g := range r.Declared {
			for _, m := range g.Matches {
				out = append(out, g.Name+" "+g.Product+" "+g.Sources[0]+": "+m.Container+" "+m.Version)
			}
		}
		return out
	}

	r := run(t, st, phpCVE)
	if got, want := declared(r), []string{"PHP php php8.2: app 8.3.37", "PHP php php8.2: legacy 8.1.31"}; !slices.Equal(got, want) {
		t.Fatalf("declared:\n got %q\nwant %q", got, want)
	}
	g := r.Declared[0]
	if !slices.Equal(g.Sources, []string{"php8.2", "php8.4"}) || !slices.Equal(g.From, []string{"Debian"}) {
		t.Errorf("sources %q from %q", g.Sources, g.From)
	}
	if app := g.Matches[0]; app.What != WhatDeclared || app.Source != "PHP_VERSION" || app.InUse != UseYes || app.Host != "docker-01" ||
		app.Image != "php:8.3.37-apache" || app.Basis != "declared by the image (PHP_VERSION), not confirmed by the distributor: not assessed for "+phpCVE {
		t.Errorf("app: %+v", app)
	}
	if legacy := g.Matches[1]; legacy.InUse != UseNo {
		t.Errorf("a stopped container is not in use: %+v", legacy)
	}
	// "No action needed" only on the host, which has no php8.2: the
	// containers' PHP is not assessed and named on its own.
	wantAnswer(t, r, AnswerOpen, "No action needed on 1 host: not installed · declared by images (not assessed) on 2 containers")

	// Java by its alias openjdk; the source names the CVE's package.
	if got := declared(run(t, st, javaCVE)); !slices.Equal(got, []string{"Java java openjdk-17: worker jdk-21.0.13+11"}) {
		t.Errorf("java: %q", got)
	}
	// The nginx container's package list has nginx: its package answers,
	// the declaration is not listed again.
	r = run(t, st, nginxCVE)
	if len(r.Declared) != 0 || !slices.Contains(lines(r), "docker-01/proxy package nginx: "+StateNotDebian) {
		t.Errorf("nginx: declared %+v, matches %q", r.Declared, lines(r))
	}
	// A CVE of software no image declares: nothing listed.
	if r := run(t, st, zlibCVE); len(r.Declared) != 0 {
		t.Errorf("zlib: %+v", r.Declared)
	}
}
