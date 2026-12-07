package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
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
