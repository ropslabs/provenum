package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestFeedGenerations(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	if _, err := s.BeginFeedImport(ctx, "nope"); err == nil {
		t.Fatal("unknown feed accepted")
	}
	gen, err := s.BeginFeedImport(ctx, "kev")
	if err != nil || gen != 1 {
		t.Fatalf("begin: %d %v", gen, err)
	}
	if err := s.InsertKEV(ctx, gen, []KEVEntry{{CVE: "CVE-2024-0001", DateAdded: "2024-01-02"}, {CVE: "CVE-2024-0002", DateAdded: "2024-01-02"}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.KEV(ctx, []string{"CVE-2024-0001"}); len(got) != 0 {
		t.Fatal("uncommitted generation is visible")
	}
	st := FeedState{Name: "kev", Gen: gen, LastAttempt: at, LastSuccess: at, LastChange: at, Records: 2, Releases: []string{"bookworm"}, SHA256: "aa"}
	if err := s.CommitFeedImport(ctx, st, func(prev FeedState) (*AuditEntry, error) {
		if prev.Gen != 0 {
			t.Errorf("previous state %+v", prev)
		}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.KEV(ctx, []string{"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"}); len(got) != 2 {
		t.Fatalf("committed generation: %v", got)
	}

	// A rejected import changes nothing visible, and its rows are pruned.
	gen, _ = s.BeginFeedImport(ctx, "kev")
	if gen != 2 {
		t.Fatalf("second generation %d", gen)
	}
	if err := s.InsertKEV(ctx, gen, []KEVEntry{{CVE: "CVE-2024-0009", DateAdded: "2024-01-02"}}); err != nil {
		t.Fatal(err)
	}
	err = s.CommitFeedImport(ctx, FeedState{Name: "kev", Gen: gen, Records: 1}, func(prev FeedState) (*AuditEntry, error) {
		if prev.Records != 2 || prev.Releases[0] != "bookworm" || prev.SHA256 != "aa" {
			t.Errorf("previous state %+v", prev)
		}
		return nil, errors.New("too few")
	})
	if !errors.Is(err, ErrFeedRejected) {
		t.Fatalf("rejection: %v", err)
	}
	if got, _ := s.KEV(ctx, []string{"CVE-2024-0001", "CVE-2024-0009"}); len(got) != 1 || got["CVE-2024-0001"].CVE == "" {
		t.Fatalf("after rejection: %v", got)
	}
	if n, err := s.PruneFeed(ctx, "kev"); err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}

	// A generation that does not follow the current one is refused.
	if err := s.CommitFeedImport(ctx, FeedState{Name: "kev", Gen: 7}, nil); err == nil {
		t.Fatal("out-of-order generation accepted")
	}

	// An accepted import with an audit entry from the check (forced).
	gen, _ = s.BeginFeedImport(ctx, "kev")
	_ = s.InsertKEV(ctx, gen, []KEVEntry{{CVE: "CVE-2024-0009", DateAdded: "2024-01-02"}})
	if err := s.CommitFeedImport(ctx, FeedState{Name: "kev", Gen: gen, Records: 1}, func(FeedState) (*AuditEntry, error) {
		return &AuditEntry{At: at, Actor: "token:t1", Action: "feed.force-import", Target: "feed:kev"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.KEV(ctx, []string{"CVE-2024-0001", "CVE-2024-0009"}); len(got) != 1 || got["CVE-2024-0009"].CVE == "" {
		t.Fatalf("forced generation: %v", got)
	}
	if a, _ := s.ListAudit(ctx, 1); len(a) != 1 || a[0].Action != "feed.force-import" {
		t.Fatalf("audit %+v", a)
	}
	if n, _ := s.PruneFeed(ctx, "kev"); n != 0 {
		t.Errorf("previous generation not removed at commit: %d rows", n)
	}

	// Attempts: a failure keeps the last success, an unchanged fetch is a success.
	later := at.Add(time.Hour)
	if err := s.RecordFeedAttempt(ctx, "kev", later, "fetch: HTTP 502"); err != nil {
		t.Fatal(err)
	}
	states, _ := s.FeedStates(ctx)
	if k := states["kev"]; k.LastError != "fetch: HTTP 502" || !k.LastErrorAt.Equal(later) || k.LastSuccess.Equal(later) || k.Gen != 2 || k.Records != 1 {
		t.Fatalf("after failure: %+v", k)
	}
	if err := s.RecordFeedAttempt(ctx, "kev", later.Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	states, _ = s.FeedStates(ctx)
	if k := states["kev"]; k.LastError != "" || !k.LastSuccess.Equal(later.Add(time.Hour)) || k.LastChange.Equal(later.Add(time.Hour)) {
		t.Fatalf("after unchanged fetch: %+v", k)
	}
}

func TestDebianAdvisories(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	gen, err := s.BeginFeedImport(ctx, "debian-tracker")
	if err != nil {
		t.Fatal(err)
	}
	rows := []DebianAdvisory{
		{Release: "bookworm", Source: "openssl", Advisory: "CVE-2099-0002", Status: "resolved", FixedVersion: "3.0.99-1~deb12u1", Urgency: "not yet assigned"},
		{Release: "bookworm", Source: "openssl", Advisory: "TEMP-0000000-ABCDEF", Status: "open", Urgency: "unimportant", NoDSA: "Minor issue", NextPointUpdate: true},
		{Release: "trixie", Source: "openssl", Advisory: "CVE-2099-0002", Status: "resolved", FixedVersion: "0", Urgency: "not yet assigned"},
		{Release: "bookworm", Source: "curl", Advisory: "CVE-2099-0003", Status: "undetermined", Urgency: "not yet assigned"},
	}
	// More rows than one write batch.
	for i := range 1500 {
		rows = append(rows, DebianAdvisory{Release: "sid", Source: "linux", Advisory: fmt.Sprintf("CVE-2099-%05d", 10000+i), Status: "open", Urgency: "not yet assigned"})
	}
	if err := s.InsertDebianAdvisories(ctx, gen, rows); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.DebianAdvisories(ctx, "bookworm", []string{"openssl"}); len(got) != 0 {
		t.Fatal("uncommitted generation is visible")
	}
	if err := s.CommitFeedImport(ctx, FeedState{Name: "debian-tracker", Gen: gen, Records: int64(len(rows))}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.DebianAdvisories(ctx, "bookworm", []string{"openssl", "curl", "zlib"})
	if err != nil {
		t.Fatal(err)
	}
	want := []DebianAdvisory{rows[3], rows[0], rows[1]}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("bookworm:\n got %+v\nwant %+v", got, want)
	}
	if got, _ := s.DebianAdvisories(ctx, "sid", []string{"linux"}); len(got) != 1500 {
		t.Fatalf("sid linux: %d rows", len(got))
	}
	if err := s.InsertDebianAdvisories(ctx, gen+1, rows[:1:1]); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertDebianAdvisories(ctx, gen+1, rows[:1:1]); err == nil {
		t.Fatal("duplicate row accepted")
	}
}

// TestFeedImportsKeepDatabaseSize imports the same feed many times: only
// the current generation stays, and the space of the previous one is reused,
// so the database does not grow with every import.
func TestFeedImportsKeepDatabaseSize(t *testing.T) {
	s, path := openTest(t)
	ctx := context.Background()
	const rows = 20_000
	size := func() (pages int64, bytes int64) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
			t.Fatal(err)
		}
		if err := s.w.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return pages, fi.Size()
	}
	var afterSecond int64
	for i := range 8 {
		gen, err := s.BeginFeedImport(ctx, "debian-tracker")
		if err != nil {
			t.Fatal(err)
		}
		batch := make([]DebianAdvisory, 0, rows)
		for j := range rows {
			batch = append(batch, DebianAdvisory{Release: "bookworm", Source: fmt.Sprintf("pkg%05d", j), Advisory: "CVE-2099-0001",
				Status: "resolved", FixedVersion: fmt.Sprintf("1.%d-%d", i, j), Urgency: "not yet assigned"})
		}
		if err := s.InsertDebianAdvisories(ctx, gen, batch); err != nil {
			t.Fatal(err)
		}
		if err := s.CommitFeedImport(ctx, FeedState{Name: "debian-tracker", Gen: gen, Records: rows}, nil); err != nil {
			t.Fatal(err)
		}
		var n int64
		if err := s.w.QueryRowContext(ctx, "SELECT count(*) FROM feed_debian").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != rows {
			t.Fatalf("import %d: %d rows stored, want only the current %d", i+1, n, rows)
		}
		pages, bytes := size()
		t.Logf("import %d: %d pages, %d bytes", i+1, pages, bytes)
		switch {
		case i == 1:
			afterSecond = bytes
		case i > 1 && bytes > afterSecond+afterSecond/10:
			t.Fatalf("import %d: database grew from %d to %d bytes", i+1, afterSecond, bytes)
		}
	}
}

// Frozen releases (ADR 0011): rows are copied into the next generation,
// and the release state round-trips.
func TestCarryFeedReleases(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)
	row := func(rel, src string) DebianAdvisory {
		return DebianAdvisory{Release: rel, Source: src, Advisory: "CVE-2024-0001", Status: "resolved", FixedVersion: "1.2-3", Urgency: "high", NoDSA: "minor", NoDSAReason: "postponed", NextPointUpdate: true}
	}
	gen, _ := s.BeginFeedImport(ctx, "debian-tracker")
	if err := s.InsertDebianAdvisories(ctx, gen, []DebianAdvisory{row("bookworm", "a"), row("trixie", "a"), row("trixie", "b")}); err != nil {
		t.Fatal(err)
	}
	st := FeedState{Name: "debian-tracker", Gen: gen, LastSuccess: at, Records: 3, Releases: []string{"bookworm", "trixie"},
		ReleaseState: map[string]ReleaseState{"bookworm": {Records: 1}, "trixie": {Records: 2}}}
	if err := s.CommitFeedImport(ctx, st, nil); err != nil {
		t.Fatal(err)
	}

	gen2, _ := s.BeginFeedImport(ctx, "debian-tracker")
	if err := s.InsertDebianAdvisories(ctx, gen2, []DebianAdvisory{row("bookworm", "a")}); err != nil {
		t.Fatal(err)
	}
	carried, err := s.CarryFeedReleases(ctx, "debian-tracker", gen, gen2, []string{"trixie"})
	if err != nil || carried["trixie"] != 2 || len(carried) != 1 {
		t.Fatalf("carried %v %v", carried, err)
	}
	st.Gen, st.ReleaseState = gen2, map[string]ReleaseState{"bookworm": {Records: 1}, "trixie": {Records: 2, MissingSince: at}}
	if err := s.CommitFeedImport(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.DebianAdvisories(ctx, "trixie", []string{"a", "b"})
	if err != nil || len(got) != 2 || got[0] != row("trixie", "a") {
		t.Fatalf("frozen rows %+v %v", got, err)
	}
	states, _ := s.FeedStates(ctx)
	if since, frozen := states["debian-tracker"].Frozen("trixie"); !frozen || !since.Equal(at) {
		t.Fatalf("state %+v", states["debian-tracker"])
	}
	if _, frozen := states["debian-tracker"].Frozen("bookworm"); frozen {
		t.Fatal("bookworm frozen")
	}
	if _, err := s.CarryFeedReleases(ctx, "kev", 1, 2, []string{"x"}); err == nil {
		t.Fatal("kev has no releases")
	}
}

// Ubuntu rows: the standard and the Pro archive may name the same source
// and advisory; a release is carried into the next generation; the table
// has no rowid, and pruning still removes every other generation.
func TestUbuntuAdvisoriesGenerations(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	count := func(gen int64) (n int64) {
		t.Helper()
		if err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM feed_ubuntu WHERE gen = ?`, gen).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	rows := []UbuntuAdvisory{
		{Release: "20.04", Source: "tesseract", Advisory: "CVE-2026-88049", Pro: true, FixedVersion: "4.1.1-2ubuntu0.1~esm1", Priority: "medium"},
		{Release: "24.04", Source: "libfile-find-rule-perl", Advisory: "CVE-2011-10007", FixedVersion: "0.34-3ubuntu0.24.04.1", Priority: "medium"},
		{Release: "24.04", Source: "libfile-find-rule-perl", Advisory: "CVE-2011-10007", Pro: true, FixedVersion: "0.34-3ubuntu0.24.04.1+esm1", Priority: "medium"},
		{Release: "24.04", Source: "db4o", Advisory: "CVE-2014-1869", Priority: "negligible"},
	}
	kernel := []UbuntuKernelAdvisory{
		{Release: "20.04", Advisory: "CVE-2025-37818", Pro: true, Priority: "medium", Variants: map[string]UbuntuKernelFix{"linux-aws-5.15": {}}},
		{Release: "24.04", Advisory: "CVE-2025-37818", Priority: "medium", Variants: map[string]UbuntuKernelFix{
			"linux-gcp-6.14": {FixedVersion: "6.14.0-1011.11~24.04.1"}, "linux": {Priority: "low"}}},
	}
	gen, _ := s.BeginFeedImport(ctx, "ubuntu-osv")
	if err := s.InsertUbuntuAdvisories(ctx, gen, rows); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertUbuntuKernelAdvisories(ctx, gen, kernel); err != nil {
		t.Fatal(err)
	}
	// The same row twice is a broken import, not a silent overwrite.
	if err := s.InsertUbuntuAdvisories(ctx, gen, rows[1:2]); err == nil {
		t.Fatal("duplicate row stored")
	}
	st := FeedState{Name: "ubuntu-osv", Gen: gen, LastSuccess: t0, Records: 4, Releases: []string{"20.04", "24.04"}}
	if err := s.CommitFeedImport(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	// The rows of several advisories, every release and archive, sorted.
	of, err := s.UbuntuAdvisoriesOf(ctx, []string{"CVE-2011-10007", "CVE-2026-88049", "CVE-2099-0000"})
	if err != nil || !reflect.DeepEqual(of, []UbuntuAdvisory{rows[0], rows[1], rows[2]}) {
		t.Errorf("rows of advisories: %+v %v", of, err)
	}
	gen2, _ := s.BeginFeedImport(ctx, "ubuntu-osv")
	if err := s.InsertUbuntuAdvisories(ctx, gen2, rows[1:2]); err != nil {
		t.Fatal(err)
	}
	carried, err := s.CarryFeedReleases(ctx, "ubuntu-osv", gen, gen2, []string{"20.04"})
	if err != nil || carried["20.04"] != 2 { // one row of each table
		t.Fatalf("carried %v %v", carried, err)
	}
	st.Gen, st.Records = gen2, 2
	if err := s.CommitFeedImport(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	if n := count(gen); n != 0 {
		t.Errorf("%d rows of the old generation left", n)
	}
	if n := count(gen2); n != 2 {
		t.Errorf("%d rows in the current generation, want 2", n)
	}
	var pro bool
	if err := s.r.QueryRowContext(ctx, `SELECT pro FROM feed_ubuntu WHERE gen = ? AND release = '20.04'`, gen2).Scan(&pro); err != nil || !pro {
		t.Errorf("carried row: pro %v %v", pro, err)
	}
	var variants string
	var kn int
	if err := s.r.QueryRowContext(ctx, `SELECT count(*), max(variants) FROM feed_ubuntu_kernel WHERE gen = ?`, gen2).Scan(&kn, &variants); err != nil ||
		kn != 1 || variants != `{"linux-aws-5.15":[""]}` {
		t.Errorf("kernel rows: %d %s %v", kn, variants, err)
	}
	var old int
	if err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM feed_ubuntu_kernel WHERE gen = ?`, gen).Scan(&old); err != nil || old != 0 {
		t.Errorf("%d kernel rows of the old generation left (%v)", old, err)
	}
}

// The variants column round-trips; keys are sorted, a priority override is
// kept, and an advisory without variants is refused.
func TestKernelVariantsEncoding(t *testing.T) {
	v := map[string]UbuntuKernelFix{"linux-gcp-6.14": {FixedVersion: "6.14.0-1011.11~24.04.1"}, "linux": {Priority: "low"}}
	s, err := EncodeKernelVariants(v)
	if err != nil || s != `{"linux":["","low"],"linux-gcp-6.14":["6.14.0-1011.11~24.04.1"]}` {
		t.Fatalf("encoded %s %v", s, err)
	}
	back, err := DecodeKernelVariants(s)
	if err != nil || !reflect.DeepEqual(back, v) {
		t.Fatalf("decoded %+v %v", back, err)
	}
	if _, err := EncodeKernelVariants(nil); err == nil {
		t.Error("no variants accepted")
	}
	if _, err := DecodeKernelVariants(`{"linux": ["a", "b", "c"]}`); err == nil {
		t.Error("three values accepted")
	}
}

// Migration 0012 fills the release state of an existing tracker import.
func TestFeedReleaseStateBackfill(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	gen, _ := s.BeginFeedImport(ctx, "debian-tracker")
	rows := []DebianAdvisory{{Release: "bookworm", Source: "a", Advisory: "CVE-1", Status: "open"},
		{Release: "trixie", Source: "a", Advisory: "CVE-1", Status: "open"}, {Release: "trixie", Source: "b", Advisory: "CVE-1", Status: "open"}}
	if err := s.InsertDebianAdvisories(ctx, gen, rows); err != nil {
		t.Fatal(err)
	}
	if err := s.CommitFeedImport(ctx, FeedState{Name: "debian-tracker", Gen: gen, Records: 3, Releases: []string{"bookworm", "trixie"}}, nil); err != nil {
		t.Fatal(err)
	}
	body, err := migrations.ReadFile("migrations/0012_feed_release_state.sql")
	if err != nil {
		t.Fatal(err)
	}
	update := string(body[strings.Index(string(body), "UPDATE feed_state"):])
	if _, err := s.w.ExecContext(ctx, update); err != nil {
		t.Fatal(err)
	}
	states, _ := s.FeedStates(ctx)
	if rs := states["debian-tracker"].ReleaseState; len(rs) != 2 || rs["bookworm"].Records != 1 || rs["trixie"].Records != 2 {
		t.Fatalf("release state %+v", rs)
	}
}

// addAsset creates an active host with an asset on osID/codename.
func addAsset(t *testing.T, s *SQLite, name, osID, codename string) {
	t.Helper()
	addAssetVersion(t, s, name, osID, codename, "")
}

// addAssetVersion is addAsset with a VERSION_ID.
func addAssetVersion(t *testing.T, s *SQLite, name, osID, codename, versionID string) {
	t.Helper()
	ctx := context.Background()
	h := Host{ID: "id-" + name, Name: name, Address: name, Port: 22, User: "provenum", Mode: ModeSSHInstalled,
		KeyStatus: KeyPending, CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateHost(ctx, h, AuditEntry{Actor: "t", Action: "host.create"}); err != nil {
		t.Fatal(err)
	}
	err := s.Ingest(ctx, h.ID, func(Inventory) (*InventoryChanges, error) {
		return &InventoryChanges{Asset: Asset{HostID: h.ID, OSID: osID, OSCodename: codename, OSVersionID: versionID, FirstSeen: t0, LastSeen: t0}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestReleaseInUse(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	addAsset(t, s, "web-01", "debian", "bookworm")
	addAsset(t, s, "web-02", "ubuntu", "trixie") // not a Debian host
	addAssetVersion(t, s, "app-01", "ubuntu", "noble", "24.04")
	for _, tc := range []struct {
		ids       []string
		release   string
		versionID bool
		want      bool
	}{
		{[]string{"debian"}, "bookworm", false, true},
		{[]string{"debian"}, "trixie", false, false},
		{[]string{"debian", "ubuntu"}, "trixie", false, true},
		{nil, "bookworm", false, false},
		// Ubuntu's feed names releases by VERSION_ID (ubuntu-osv).
		{[]string{"ubuntu"}, "24.04", true, true},
		{[]string{"ubuntu"}, "22.04", true, false},
		{[]string{"ubuntu"}, "24.04", false, false},
		{[]string{"ubuntu"}, "noble", true, false},
	} {
		if got, err := s.ReleaseInUse(ctx, tc.ids, tc.release, tc.versionID); err != nil || got != tc.want {
			t.Errorf("%v %s %v: %v %v, want %v", tc.ids, tc.release, tc.versionID, got, err, tc.want)
		}
	}
	// An archived host runs nothing.
	if _, err := s.ArchiveHost(ctx, "web-01", AuditEntry{At: t0, Actor: "t", Action: "host.archive"}); err != nil {
		t.Fatal(err)
	}
	if used, _ := s.ReleaseInUse(ctx, []string{"debian"}, "bookworm", false); used {
		t.Error("archived host counted")
	}
}

// KEV entries keep CISA's texts; migration 0019 makes the next sync import
// the catalog again, even unchanged, so that existing data gets them.
func TestKEVTexts(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	gen, _ := s.BeginFeedImport(ctx, "kev")
	e := KEVEntry{CVE: "CVE-2024-0001", DateAdded: "2024-01-02", ShortDescription: "What it is.",
		RequiredAction: "Apply updates per vendor instructions.", Notes: "https://example.test/advisory"}
	if err := s.InsertKEV(ctx, gen, []KEVEntry{e}); err != nil {
		t.Fatal(err)
	}
	st := FeedState{Name: "kev", Gen: gen, Records: 1, ETag: `"abc"`, SourceModified: t0, SHA256: "aa"}
	if err := s.CommitFeedImport(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := s.KEV(ctx, []string{e.CVE}); err != nil || got[e.CVE] != e {
		t.Fatalf("%+v %v", got, err)
	}
	body, err := migrations.ReadFile("migrations/0019_kev_text.sql")
	if err != nil {
		t.Fatal(err)
	}
	update := string(body[strings.Index(string(body), "UPDATE feed_state"):])
	if _, err := s.w.ExecContext(ctx, update); err != nil {
		t.Fatal(err)
	}
	states, _ := s.FeedStates(ctx)
	if k := states["kev"]; k.Gen != gen || k.ETag != "" || !k.SourceModified.IsZero() || k.SHA256 != "" || k.Records != 1 {
		t.Fatalf("after 0019: %+v", k)
	}
	if got, _ := s.KEV(ctx, []string{e.CVE}); len(got) != 1 {
		t.Fatal("the entries stay current until the next import")
	}
}

func TestSecuritySupport(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	if got, err := s.SecuritySupport(ctx, "12"); err != nil || got != nil {
		t.Fatalf("before an import: %+v %v", got, err)
	}
	gen, _ := s.BeginFeedImport(ctx, "debian-security-support")
	es := []SecuritySupport{
		{Release: "12", Seq: 2, Pattern: "golang.*", Status: "limited", Details: "static linking"},
		{Release: "12", Seq: 1, Pattern: "examplecrypt", Status: "non-supported", LastVersion: "5.5.4-2", Ends: "2025-01-01"},
		{Release: "13", Seq: 1, Pattern: "exampleweb", Status: "non-supported", LastVersion: "2.40.1-1"},
	}
	if err := s.InsertSecuritySupport(ctx, gen, es); err != nil {
		t.Fatal(err)
	}
	if err := s.CommitFeedImport(ctx, FeedState{Name: "debian-security-support", Gen: gen, Records: 3}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.SecuritySupport(ctx, "12")
	if err != nil || !reflect.DeepEqual(got, []SecuritySupport{es[1], es[0]}) {
		t.Fatalf("in list order: %+v %v", got, err)
	}
	if n, err := s.PruneFeed(ctx, "debian-security-support"); err != nil || n != 0 {
		t.Errorf("prune: %d %v", n, err)
	}
}

// The kernel rows of one variant: its fixed version, its priority over the
// advisory's, and the standard and Pro rows apart. An advisory that does
// not list the variant is left out (no data, never "not affected"), and a
// name that is not a kernel variant never reaches the JSON path.
func TestUbuntuKernelAdvisoriesOfVariant(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	kernel := []UbuntuKernelAdvisory{
		{Release: "24.04", Advisory: "CVE-2025-1", Priority: "medium", Variants: map[string]UbuntuKernelFix{
			"linux": {FixedVersion: "6.8.0-60.63", Priority: "high"}, "linux-aws": {FixedVersion: "6.8.0-1030.32"}}},
		{Release: "24.04", Advisory: "CVE-2025-1", Pro: true, Priority: "medium", Variants: map[string]UbuntuKernelFix{"linux": {}}},
		{Release: "24.04", Advisory: "CVE-2025-2", Priority: "low", Variants: map[string]UbuntuKernelFix{"linux-hwe-6.11": {}}},
		{Release: "24.04", Advisory: "CVE-2025-3", Priority: "low", Variants: map[string]UbuntuKernelFix{"linux": {}}},
		{Release: "22.04", Advisory: "CVE-2025-1", Priority: "medium", Variants: map[string]UbuntuKernelFix{"linux": {FixedVersion: "5.15.0-140.150"}}},
	}
	gen, _ := s.BeginFeedImport(ctx, "ubuntu-osv")
	if err := s.InsertUbuntuKernelAdvisories(ctx, gen, kernel); err != nil {
		t.Fatal(err)
	}
	if err := s.CommitFeedImport(ctx, FeedState{Name: "ubuntu-osv", Gen: gen, LastSuccess: t0, Releases: []string{"22.04", "24.04"}}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := queryUbuntuKernelAdvisories(ctx, s.r, "24.04", "linux")
	if err != nil {
		t.Fatal(err)
	}
	want := []UbuntuAdvisory{
		{Release: "24.04", Source: "linux", Advisory: "CVE-2025-1", FixedVersion: "6.8.0-60.63", Priority: "high"},
		{Release: "24.04", Source: "linux", Advisory: "CVE-2025-1", Pro: true, Priority: "medium"},
		{Release: "24.04", Source: "linux", Advisory: "CVE-2025-3", Priority: "low"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("linux in 24.04:\n got %+v\nwant %+v", got, want)
	}
	if got, err := queryUbuntuKernelAdvisories(ctx, s.r, "24.04", "linux-aws"); err != nil || len(got) != 1 || got[0].FixedVersion != "6.8.0-1030.32" {
		t.Errorf("linux-aws: %+v %v", got, err)
	}
	if got, err := queryUbuntuKernelAdvisories(ctx, s.r, "24.04", "linux-gcp"); err != nil || len(got) != 0 {
		t.Errorf("a variant listed nowhere: %+v %v", got, err)
	}
	for _, bad := range []string{`linux"`, "openssl", "linux-aws.*", ""} {
		if _, err := queryUbuntuKernelAdvisories(ctx, s.r, "24.04", bad); err == nil {
			t.Errorf("variant %q accepted", bad)
		}
	}
}
