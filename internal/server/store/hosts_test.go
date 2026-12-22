package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHosts(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	audit := AuditEntry{At: t0, Actor: "test", Action: "host.create"}
	web := Host{ID: "h1", Name: "web-01", Address: "192.0.2.10", Port: 22, User: "provenum", Mode: ModeSSHInstalled,
		Labels: []string{"web", "prod"}, OfferedKeys: []string{"ssh-ed25519 AAAA"}, KeyStatus: KeyPending, CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateHost(ctx, web, audit); err != nil {
		t.Fatal(err)
	}
	dup := web
	dup.ID = "h2"
	if err := s.CreateHost(ctx, dup, audit); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate name: %v", err)
	}
	db := Host{ID: "h3", Name: "db-01", Address: "db-01.example", Port: 2222, User: "provenum", Mode: ModeSSHTemporary,
		KeyStatus: KeyPending, KeyError: "connection refused", CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateHost(ctx, db, audit); err != nil {
		t.Fatal(err)
	}

	got, err := s.HostByName(ctx, "web-01")
	if err != nil || !slices.Equal(got.Labels, web.Labels) || !slices.Equal(got.OfferedKeys, web.OfferedKeys) || got.KeyStatus != KeyPending || got.HostKey != "" {
		t.Fatalf("%+v %v", got, err)
	}
	got.HostKey, got.KeyStatus, got.OfferedKeys, got.UpdatedAt = "ssh-ed25519 AAAA", KeyConfirmed, nil, t0.Add(time.Hour)
	confirm := AuditEntry{At: t0, Actor: "test", Action: "host.key.confirm", Target: "host:web-01"}
	if err := s.UpdateHost(ctx, got, &confirm); err != nil {
		t.Fatal(err)
	}
	if h, _ := s.HostByName(ctx, "web-01"); h.KeyStatus != KeyConfirmed || h.HostKey != "ssh-ed25519 AAAA" || len(h.OfferedKeys) != 0 || !h.UpdatedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("after update: %+v", h)
	}

	list, err := s.ListHosts(ctx)
	if err != nil || len(list) != 2 || list[0].Name != "db-01" || list[1].Name != "web-01" || list[0].KeyError != "connection refused" {
		t.Fatalf("list: %+v %v", list, err)
	}

	purge := func(Purged) AuditEntry {
		return AuditEntry{At: t0, Actor: "test", Action: "host.purge", Target: "host:db-01"}
	}
	if _, err := s.PurgeHost(ctx, "db-01", purge); !errors.Is(err, ErrNotArchived) {
		t.Errorf("purge of an active host: %v", err)
	}
	if _, err := s.RestoreHost(ctx, "db-01", audit); !errors.Is(err, ErrNotArchived) {
		t.Errorf("restore of an active host: %v", err)
	}
	archived, err := s.ArchiveHost(ctx, "db-01", AuditEntry{At: t0.Add(time.Hour), Actor: "test", Action: "host.archive"})
	if err != nil || !archived.ArchivedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("archive: %+v %v", archived, err)
	}
	if _, err := s.ArchiveHost(ctx, "db-01", audit); !errors.Is(err, ErrArchived) {
		t.Errorf("archive twice: %v", err)
	}
	if h, _ := s.HostByName(ctx, "db-01"); !h.Archived() {
		t.Errorf("not archived: %+v", h)
	}
	if h, err := s.RestoreHost(ctx, "db-01", audit); err != nil || h.Archived() {
		t.Errorf("restore: %+v %v", h, err)
	}
	if h, _ := s.HostByName(ctx, "db-01"); h.Archived() {
		t.Errorf("still archived: %+v", h)
	}
	if _, err := s.ArchiveHost(ctx, "db-01", audit); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PurgeHost(ctx, "db-01", purge); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PurgeHost(ctx, "db-01", purge); !errors.Is(err, ErrNotFound) {
		t.Errorf("purge twice: %v", err)
	}
	if _, err := s.HostByName(ctx, "db-01"); !errors.Is(err, ErrNotFound) {
		t.Errorf("purged host found: %v", err)
	}
	if err := s.UpdateHost(ctx, Host{ID: "nope", Name: "x", Address: "x", Port: 22, User: "u", Mode: ModeSSHInstalled, KeyStatus: KeyPending}, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("update unknown: %v", err)
	}
	// create x2, key confirm, archive, restore, archive, purge
	if a, _ := s.ListAudit(ctx, 10); len(a) != 7 || a[0].Action != "host.purge" {
		t.Errorf("audit entries: %+v", a)
	}
}

// The database itself refuses a trusted state without a key, and SSH key
// states for upload hosts.
func TestHostConstraints(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	base := Host{ID: "h", Name: "h", Address: "a", Port: 22, User: "u", Mode: ModeSSHInstalled}
	for name, edit := range map[string]func(*Host){
		"confirmed without key": func(h *Host) { h.KeyStatus = KeyConfirmed },
		"mismatch without key":  func(h *Host) { h.KeyStatus = KeyMismatch },
		"pending with key":      func(h *Host) { h.KeyStatus, h.HostKey = KeyPending, "ssh-ed25519 AAAA" },
		"upload with key state": func(h *Host) { h.Mode, h.KeyStatus = ModeUpload, KeyPending },
		"ssh without key state": func(h *Host) { h.KeyStatus = KeyNone },
		"unknown mode":          func(h *Host) { h.Mode, h.KeyStatus = "telnet", KeyPending },
		"port 0":                func(h *Host) { h.Port, h.KeyStatus = 0, KeyPending },
	} {
		h := base
		edit(&h)
		if err := s.CreateHost(ctx, h, AuditEntry{Actor: "test", Action: "x"}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestScansAndSnapshots(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	h := Host{ID: "h1", Name: "web-01", Address: "a", Port: 22, User: "u", Mode: ModeSSHInstalled, KeyStatus: KeyPending, CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateHost(ctx, h, AuditEntry{Actor: "t", Action: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LatestSnapshot(ctx, "h1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no snapshot yet: %v", err)
	}
	ok := ScanRun{HostID: "h1", Trigger: "manual", StartedAt: t0, FinishedAt: t0.Add(2 * time.Second), Status: "ok", Duration: 2 * time.Second}
	js := []byte(`{"schema":1,"collectors":[]}`)
	if err := s.RecordScan(ctx, ok, &Snapshot{HostID: "h1", CollectedAt: t0, ReceivedAt: t0.Add(2 * time.Second), JSON: js}); err != nil {
		t.Fatal(err)
	}
	failed := ScanRun{HostID: "h1", Trigger: "schedule", StartedAt: t0.Add(time.Hour), FinishedAt: t0.Add(time.Hour), Status: "failed", Error: "connection refused"}
	if err := s.RecordScan(ctx, failed, nil); err != nil {
		t.Fatal(err)
	}
	last, err := s.LastScans(ctx)
	if err != nil || last["h1"].Status != "failed" || last["h1"].Error != "connection refused" || last["h1"].Trigger != "schedule" {
		t.Fatalf("last: %+v %v", last, err)
	}
	// A failed scan keeps the previous snapshot: unknown is not absent.
	snap, err := s.LatestSnapshot(ctx, "h1")
	if err != nil || string(snap.JSON) != string(js) || !snap.CollectedAt.Equal(t0) {
		t.Fatalf("snapshot: %+v %v", snap, err)
	}
	if _, err := s.ArchiveHost(ctx, "web-01", AuditEntry{Actor: "t", Action: "x"}); err != nil {
		t.Fatal(err)
	}
	// Archived: the snapshot stays.
	if _, err := s.LatestSnapshot(ctx, "h1"); err != nil {
		t.Errorf("archive dropped the snapshot: %v", err)
	}
	if _, err := s.PurgeHost(ctx, "web-01", func(Purged) AuditEntry { return AuditEntry{Actor: "t", Action: "x"} }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LatestSnapshot(ctx, "h1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("snapshot outlived its host: %v", err)
	}
	if last, _ := s.LastScans(ctx); len(last) != 0 {
		t.Errorf("scan runs outlived their host: %v", last)
	}
}

func TestPruneScanRunsKeepsTheLatest(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	for _, id := range []string{"h1", "h2"} {
		h := Host{ID: id, Name: "host-" + id, Address: "a", Port: 22, User: "u", Mode: ModeSSHInstalled, KeyStatus: KeyPending, CreatedAt: t0, UpdatedAt: t0}
		if err := s.CreateHost(ctx, h, AuditEntry{Actor: "t", Action: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	record := func(host string, at time.Time) {
		t.Helper()
		run := ScanRun{HostID: host, Trigger: "schedule", StartedAt: at, FinishedAt: at, Status: "ok"}
		if err := s.RecordScan(ctx, run, nil); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 5 {
		record("h1", t0.Add(time.Duration(i)*time.Hour))
	}
	record("h2", t0) // only one run, and an old one
	count := func(host string) int {
		t.Helper()
		var n int
		if err := s.r.QueryRowContext(ctx, "SELECT count(*) FROM scan_runs WHERE host_id = ?", host).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	n, err := s.PruneScanRuns(ctx, "h1", t0.Add(3*time.Hour))
	if err != nil || n != 3 || count("h1") != 2 {
		t.Fatalf("pruned %d (%v), %d left; want 3 pruned, 2 left", n, err, count("h1"))
	}
	// Everything is older than the cut-off: the latest run stays.
	if n, err := s.PruneScanRuns(ctx, "h1", t0.Add(24*time.Hour)); err != nil || n != 1 || count("h1") != 1 {
		t.Fatalf("pruned %d (%v), %d left; want 1 pruned, 1 left", n, err, count("h1"))
	}
	if last, _ := s.LastScans(ctx); !last["h1"].StartedAt.Equal(t0.Add(4 * time.Hour)) {
		t.Errorf("latest run of h1 not kept: %+v", last["h1"])
	}
	if n, err := s.PruneScanRuns(ctx, "h2", t0.Add(24*time.Hour)); err != nil || n != 0 || count("h2") != 1 {
		t.Errorf("h2: pruned %d (%v), %d left; the only run must stay", n, err, count("h2"))
	}
}

// DiscardHost removes a host only if nothing was ever done with it; each
// reason to refuse is a case of its own, and a refused host stays as it was.
func TestDiscardHost(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	audit := AuditEntry{At: t0, Actor: "test", Action: "host.discard", Target: "host:x"}
	add := func(name string, mod func(*Host)) Host {
		t.Helper()
		h := Host{ID: "id-" + name, Name: name, Address: "192.0.2.10", Port: 22, User: "provenum-collect", Mode: ModeSSHInstalled,
			KeyStatus: KeyPending, KeyError: "connection refused", CreatedAt: t0, UpdatedAt: t0}
		if mod != nil {
			mod(&h)
		}
		if err := s.CreateHost(ctx, h, AuditEntry{At: t0, Actor: "test", Action: "host.create"}); err != nil {
			t.Fatal(err)
		}
		return h
	}

	add("typo", nil) // unreachable, the key never seen
	if err := s.DiscardHost(ctx, "typo", audit); err != nil {
		t.Fatalf("discard: %v", err)
	}
	if _, err := s.HostByName(ctx, "typo"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after the discard: %v", err)
	}
	if err := s.DiscardHost(ctx, "typo", audit); !errors.Is(err, ErrNotFound) {
		t.Errorf("discard of a missing host: %v", err)
	}
	if got, _ := s.ListAudit(ctx, 1); len(got) != 1 || got[0].Action != "host.discard" {
		t.Errorf("audit: %+v", got)
	}

	// A pending host that was offered keys is still discardable: nothing was trusted.
	add("offered", func(h *Host) { h.OfferedKeys, h.KeyError = []string{"ssh-ed25519 AAAA"}, "" })
	if err := s.DiscardHost(ctx, "offered", audit); err != nil {
		t.Errorf("a host with offered keys: %v", err)
	}

	for name, tc := range map[string]struct {
		mod  func(*Host)
		then func(h Host)
		want string
	}{
		"confirmed": {func(h *Host) { h.HostKey, h.KeyStatus = "ssh-ed25519 AAAA", KeyConfirmed }, nil, "host key was confirmed"},
		"changed":   {func(h *Host) { h.HostKey, h.KeyStatus = "ssh-ed25519 AAAA", KeyMismatch }, nil, "host key was confirmed"},
		"upload":    {func(h *Host) { h.Mode, h.KeyStatus = ModeUpload, KeyNone }, nil, "not in SSH installed mode"},
		"temporary": {func(h *Host) { h.Mode = ModeSSHTemporary }, nil, "not in SSH installed mode"},
		"scan run": {nil, func(h Host) {
			if err := s.RecordScan(ctx, ScanRun{HostID: h.ID, Trigger: "manual", StartedAt: t0, FinishedAt: t0, Status: "failed", Error: "x"}, nil); err != nil {
				t.Fatal(err)
			}
		}, "it was scanned"},
		"snapshot": {nil, func(h Host) {
			if err := s.RecordScan(ctx, ScanRun{HostID: h.ID, Trigger: "manual", StartedAt: t0, FinishedAt: t0, Status: "ok"},
				&Snapshot{HostID: h.ID, CollectedAt: t0, ReceivedAt: t0, JSON: []byte("{}")}); err != nil {
				t.Fatal(err)
			}
		}, "it was scanned"},
		"token": {nil, func(h Host) {
			tok := Token{ID: "t-" + h.ID, Kind: TokenIngest, Name: "x", Scopes: []string{"ingest"}, SecretHash: []byte("h-" + h.ID), HostID: h.ID, CreatedAt: t0}
			if _, err := s.ReplaceIngestToken(ctx, tok, audit); err != nil {
				t.Fatal(err)
			}
		}, "it has a token"},
	} {
		t.Run(name, func(t *testing.T) {
			h := add(name, tc.mod)
			if tc.then != nil {
				tc.then(h)
			}
			err := s.DiscardHost(ctx, name, audit)
			if !errors.Is(err, ErrNotDiscardable) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("discard: %v, want %q", err, tc.want)
			}
			if _, err := s.HostByName(ctx, name); err != nil {
				t.Errorf("the refused host is gone: %v", err)
			}
		})
	}

	archived := add("archived", nil)
	if _, err := s.ArchiveHost(ctx, archived.Name, audit); err != nil {
		t.Fatal(err)
	}
	if err := s.DiscardHost(ctx, "archived", audit); !errors.Is(err, ErrNotDiscardable) || !strings.Contains(err.Error(), "archived") {
		t.Errorf("an archived host: %v", err)
	}
}
