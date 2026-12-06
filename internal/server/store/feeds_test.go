package store

import (
	"context"
	"errors"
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
