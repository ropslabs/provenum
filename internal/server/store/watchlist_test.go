package store

import (
	"context"
	"errors"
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
