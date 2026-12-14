package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestWatchlist(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	audit := func(action string) func(WatchEntry) AuditEntry {
		return func(e WatchEntry) AuditEntry {
			return AuditEntry{At: t0, Actor: "token:t1", Action: action, Target: e.Kind + ":" + e.Value}
		}
	}
	cve, err := s.AddWatch(ctx, WatchEntry{Kind: WatchCVE, Value: "CVE-2024-4577", AddedBy: "token:t1", AddedAt: t0}, audit("watchlist.add"))
	if err != nil || cve.ID == 0 {
		t.Fatalf("AddWatch = %+v, %v", cve, err)
	}
	pkg, err := s.AddWatch(ctx, WatchEntry{Kind: WatchPackage, Value: "php8.2", AddedBy: "session:s1", AddedAt: t0}, audit("watchlist.add"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddWatch(ctx, WatchEntry{Kind: WatchCVE, Value: "CVE-2024-4577", AddedBy: "token:t1", AddedAt: t0}, audit("watchlist.add")); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate: err = %v, want ErrExists", err)
	}
	// The same value as another kind is another entry.
	if _, err := s.AddWatch(ctx, WatchEntry{Kind: WatchImage, Value: "php8.2", AddedBy: "token:t1", AddedAt: t0}, audit("watchlist.add")); err != nil {
		t.Errorf("same value, other kind: %v", err)
	}
	list, err := s.Watchlist(ctx)
	if err != nil || len(list) != 3 || list[0] != cve || list[1] != pkg {
		t.Fatalf("Watchlist = %+v, %v", list, err)
	}
	removed, err := s.RemoveWatch(ctx, pkg.ID, audit("watchlist.remove"))
	if err != nil || removed != pkg {
		t.Fatalf("RemoveWatch = %+v, %v", removed, err)
	}
	if _, err := s.RemoveWatch(ctx, pkg.ID, audit("watchlist.remove")); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove again: err = %v, want ErrNotFound", err)
	}
	entries, _ := s.ListAudit(ctx, 10)
	var got []string
	for _, a := range entries {
		got = append(got, a.Action+" "+a.Target)
	}
	want := []string{"watchlist.remove package:php8.2", "watchlist.add image:php8.2", "watchlist.add package:php8.2", "watchlist.add cve:CVE-2024-4577"}
	if len(got) != len(want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("audit[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// addComponents puts deb packages ("name/source") on the asset of host
// id-NAME, in scope.
func addComponents(t *testing.T, s *SQLite, name string, scope int64, pkgs ...string) {
	t.Helper()
	for _, p := range pkgs {
		bin, src, _ := strings.Cut(p, "/")
		_, err := s.w.ExecContext(t.Context(), `INSERT INTO components (asset_id, scope, kind, name, arch, version,
			source_name, source_version, status, first_seen) VALUES (?, ?, 'deb', ?, 'amd64', '1', ?, '1', 'installed', 0)`,
			"id-"+name, scope, bin, src)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestPackageSources(t *testing.T) {
	ctx := t.Context()
	s, _ := openTest(t)
	addAsset(t, s, "web-01", "debian", "bookworm")
	addAsset(t, s, "web-02", "debian", "trixie")
	addComponents(t, s, "web-01", 0, "openssl/openssl", "libssl3/openssl", "libfoo1/foo")
	addComponents(t, s, "web-02", 0, "openssl/openssl", "libssl3t64/openssl")
	addComponents(t, s, "web-02", 7, "libfoo1/foo-legacy") // a container
	tests := []struct {
		name     string
		isSource bool
		sources  []string
	}{
		{"openssl", true, nil},
		{"libssl3", false, []string{"openssl"}},
		{"libssl3t64", false, []string{"openssl"}},
		{"libfoo1", false, []string{"foo", "foo-legacy"}},
		{"php8.4", false, nil},
	}
	for _, tt := range tests {
		isSource, sources, err := s.PackageSources(ctx, tt.name)
		if err != nil || isSource != tt.isSource || !slices.Equal(sources, tt.sources) {
			t.Errorf("PackageSources(%s) = %v %q %v; want %v %q", tt.name, isSource, sources, err, tt.isSource, tt.sources)
		}
	}
}

// TestMigrateWatchBinary: migration 0026 turns an exact package entry that
// names only a binary package into a binary entry, so it keeps matching
// what it matched; source names and patterns stay package entries.
func TestMigrateWatchBinary(t *testing.T) {
	ctx := t.Context()
	s, _ := openTest(t)
	addAsset(t, s, "web-01", "debian", "bookworm")
	addComponents(t, s, "web-01", 0, "openssl/openssl", "libssl3/openssl", "php8.2-cli/php8.2")
	// The watchlist as migration 0025 left it.
	for _, q := range []string{"DROP INDEX components_name", "DROP TABLE watchlist", `CREATE TABLE watchlist (
		id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('cve', 'package', 'image')), value TEXT NOT NULL,
		added_by TEXT NOT NULL, added_at INTEGER NOT NULL, UNIQUE (kind, value)) STRICT`,
		`INSERT INTO watchlist (kind, value, added_by, added_at) VALUES ('package', 'libssl3', 'a', 1), ('package', 'openssl', 'a', 2),
			('package', 'libssl*', 'a', 3), ('package', 'php8.4', 'a', 4), ('cve', 'CVE-2024-4577', 'a', 5), ('image', 'php:*', 'a', 6)`,
	} {
		if _, err := s.w.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	body, err := migrations.ReadFile("migrations/0026_watch_binary.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ExecContext(ctx, string(body)); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	list, err := s.Watchlist(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range list {
		got = append(got, e.Kind+" "+e.Value)
	}
	want := []string{"binary libssl3", "package openssl", "package libssl*", "package php8.4", "cve CVE-2024-4577", "image php:*"}
	if !slices.Equal(got, want) || list[0].ID != 1 || list[0].AddedBy != "a" {
		t.Errorf("after 0026: %q, want %q (%+v)", got, want, list[0])
	}
}
