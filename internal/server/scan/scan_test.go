package scan

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/ropslabs/provenum/internal/server/ingest"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
	"github.com/ropslabs/provenum/internal/server/store"
)

const snap = `{"schema":1,"collected_at":"2026-12-03T10:00:00Z","collectors":[{"name":"dpkg","status":"ok"}]}`

type fakeCollector struct {
	mu       sync.Mutex
	fail     map[string]error
	present  map[string]gossh.PublicKey
	calls    map[string]int
	delay    time.Duration
	inFlight atomic.Int32
	maxSeen  atomic.Int32
}

func (f *fakeCollector) Installed(_ context.Context, t sshprov.Target) (sshprov.Result, error) {
	n := f.inFlight.Add(1)
	defer f.inFlight.Add(-1)
	for {
		m := f.maxSeen.Load()
		if n <= m || f.maxSeen.CompareAndSwap(m, n) {
			break
		}
	}
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[t.Name]++
	if k, ok := f.present[t.Name]; ok {
		return sshprov.Result{Presented: k}, sshprov.ErrHostKeyMismatch
	}
	if err := f.fail[t.Name]; err != nil {
		return sshprov.Result{}, err
	}
	return sshprov.Result{Snapshot: []byte(snap)}, nil
}

func (f *fakeCollector) Temporary(ctx context.Context, t sshprov.Target) (sshprov.Result, error) {
	return f.Installed(ctx, t)
}

func key(t *testing.T) gossh.PublicKey {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := gossh.NewPublicKey(pub)
	return k
}

func setup(t *testing.T, hosts map[string]store.KeyStatus) (*store.SQLite, *fakeCollector, map[string]gossh.PublicKey) {
	t.Helper()
	st, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	keys := map[string]gossh.PublicKey{}
	now := time.Now().UTC().Truncate(time.Second)
	for name, ks := range hosts {
		h := store.Host{ID: "id-" + name, Name: name, Address: name, Port: 22, User: "provenum", Mode: store.ModeSSHInstalled, KeyStatus: ks, CreatedAt: now, UpdatedAt: now}
		if ks == store.KeyConfirmed || ks == store.KeyMismatch {
			keys[name] = key(t)
			h.HostKey = sshprov.FormatKey(keys[name])
		}
		if err := st.CreateHost(context.Background(), h, store.AuditEntry{Actor: "t", Action: "host.create"}); err != nil {
			t.Fatal(err)
		}
	}
	return st, &fakeCollector{fail: map[string]error{}, present: map[string]gossh.PublicKey{}, calls: map[string]int{}}, keys
}

func wait(t *testing.T, s *Service, id string) Job {
	t.Helper()
	s.Wait()
	j, ok := s.Job(id)
	if !ok || !j.Done {
		t.Fatalf("job %s: %+v %v", id, j, ok)
	}
	return j
}

func byName(j Job) map[string]HostResult {
	m := map[string]HostResult{}
	for _, h := range j.Hosts {
		m[h.Name] = h
	}
	return m
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestScanRecordsAndSkips(t *testing.T) {
	st, coll, _ := setup(t, map[string]store.KeyStatus{"ok-01": store.KeyConfirmed, "down-01": store.KeyConfirmed, "new-01": store.KeyPending, "moved-01": store.KeyMismatch})
	coll.fail["down-01"] = errors.New("down-01: cannot connect: connection refused")
	ctx := context.Background()
	s := New(ctx, st, coll, quiet, Options{})

	job, err := s.Start(ctx, nil, "manual")
	if err != nil || len(job.Hosts) != 4 {
		t.Fatalf("%+v %v", job, err)
	}
	r := byName(wait(t, s, job.ID))
	if r["ok-01"].Status != StatusOK || r["down-01"].Status != StatusFailed || !strings.Contains(r["down-01"].Error, "connection refused") {
		t.Errorf("results: %+v", r)
	}
	if r["new-01"].Status != StatusSkipped || !strings.Contains(r["new-01"].Error, "confirm-key new-01") ||
		r["moved-01"].Status != StatusSkipped || !strings.Contains(r["moved-01"].Error, "host_key_mismatch") {
		t.Errorf("skips: %+v", r)
	}
	if coll.calls["new-01"]+coll.calls["moved-01"] != 0 {
		t.Error("a host without a confirmed key was contacted")
	}
	got, err := st.LatestSnapshot(ctx, "id-ok-01")
	if err != nil || string(got.JSON) != snap || got.CollectedAt.Format(time.RFC3339) != "2026-12-03T10:00:00Z" {
		t.Errorf("snapshot: %+v %v", got, err)
	}
	last, _ := st.LastScans(ctx)
	if last["id-ok-01"].Status != "ok" || last["id-down-01"].Status != "failed" || len(last) != 2 {
		t.Errorf("runs: %+v", last)
	}

	if _, err := s.Start(ctx, []string{"ok-01", "nope"}, "manual"); !errors.Is(err, ErrUnknownHost) {
		t.Errorf("unknown host: %v", err)
	}
}

func TestScanStopsAtHostKeyMismatch(t *testing.T) {
	st, coll, keys := setup(t, map[string]store.KeyStatus{"web-01": store.KeyConfirmed})
	other := key(t)
	coll.present["web-01"] = other
	ctx := context.Background()
	s := New(ctx, st, coll, quiet, Options{})
	job, _ := s.Start(ctx, []string{"web-01"}, "manual")
	if r := byName(wait(t, s, job.ID)); r["web-01"].Status != StatusFailed {
		t.Fatalf("%+v", r)
	}
	h, _ := st.HostByName(ctx, "web-01")
	if h.KeyStatus != store.KeyMismatch || h.HostKey != sshprov.FormatKey(keys["web-01"]) || len(h.OfferedKeys) != 1 || h.OfferedKeys[0] != sshprov.FormatKey(other) {
		t.Fatalf("host after mismatch: %+v", h)
	}
	audit, _ := st.ListAudit(ctx, 1)
	if len(audit) != 1 || audit[0].Action != "host.key.mismatch" || audit[0].Actor != "system" || !strings.Contains(audit[0].Detail, sshprov.Fingerprint(other)) {
		t.Errorf("audit: %+v", audit)
	}
	// Not contacted again.
	job, _ = s.Start(ctx, []string{"web-01"}, "manual")
	if r := byName(wait(t, s, job.ID)); r["web-01"].Status != StatusSkipped || coll.calls["web-01"] != 1 {
		t.Errorf("second scan: %+v, calls %d", r, coll.calls["web-01"])
	}
}

func TestScanWorkerLimit(t *testing.T) {
	hosts := map[string]store.KeyStatus{}
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		hosts[n] = store.KeyConfirmed
	}
	st, coll, _ := setup(t, hosts)
	coll.delay = 50 * time.Millisecond
	ctx := context.Background()
	s := New(ctx, st, coll, quiet, Options{Workers: 3})
	job, _ := s.Start(ctx, nil, "manual")
	wait(t, s, job.ID)
	if m := coll.maxSeen.Load(); m > 3 || m < 2 {
		t.Errorf("max concurrent collections %d with 3 workers", m)
	}
}

func TestSchedule(t *testing.T) {
	st, coll, _ := setup(t, map[string]store.KeyStatus{"a": store.KeyConfirmed, "b": store.KeyConfirmed, "p": store.KeyPending})
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, st, coll, quiet, Options{Interval: 200 * time.Millisecond})
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	time.Sleep(700 * time.Millisecond)
	cancel()
	<-done
	s.Wait()
	coll.mu.Lock()
	defer coll.mu.Unlock()
	if coll.calls["a"] < 2 || coll.calls["b"] < 2 || coll.calls["p"] != 0 {
		t.Errorf("calls after 3 rounds: %v", coll.calls)
	}
	last, _ := st.LastScans(context.Background())
	if last["id-a"].Trigger != "schedule" {
		t.Errorf("trigger: %+v", last["id-a"])
	}
	for _, id := range []string{"x", "y", "web-01"} {
		if o := offset(id, time.Minute); o < 0 || o >= time.Minute {
			t.Errorf("offset %v", o)
		}
	}
}

// TestScheduleAfterClockStepsBack: a clock that ran a day ahead is
// corrected right after a round began. Scans go on at once, not a day
// later.
func TestScheduleAfterClockStepsBack(t *testing.T) {
	st, coll, _ := setup(t, map[string]store.KeyStatus{"a": store.KeyConfirmed, "b": store.KeyConfirmed})
	ctx, cancel := context.WithCancel(context.Background())
	// Only the first reading, the start of the first round, is a day ahead.
	var read atomic.Bool
	s := New(ctx, st, coll, quiet, Options{Interval: 100 * time.Millisecond, Now: func() time.Time {
		if read.CompareAndSwap(false, true) {
			return time.Now().Add(24 * time.Hour)
		}
		return time.Now()
	}})
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done; s.Wait() }()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		coll.mu.Lock()
		a, b := coll.calls["a"], coll.calls["b"]
		coll.mu.Unlock()
		if a >= 2 && b >= 2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the clock stepped back: calls a=%d b=%d, want 2 each", a, b)
		}
	}
}

// pruneRecorder records the history cut-offs the service asks for.
type pruneRecorder struct {
	store.Store
	mu   sync.Mutex
	cuts map[string]time.Time
}

func (p *pruneRecorder) PruneScanRuns(ctx context.Context, hostID string, before time.Time) (int64, error) {
	p.mu.Lock()
	p.cuts[hostID] = before
	p.mu.Unlock()
	return p.Store.PruneScanRuns(ctx, hostID, before)
}

func TestScanPrunesHistory(t *testing.T) {
	st, coll, _ := setup(t, map[string]store.KeyStatus{"ok-01": store.KeyConfirmed, "down-01": store.KeyConfirmed, "new-01": store.KeyPending})
	coll.fail["down-01"] = errors.New("down-01: connection refused")
	rec := &pruneRecorder{Store: st, cuts: map[string]time.Time{}}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	s := New(ctx, rec, coll, quiet, Options{History: 48 * time.Hour, Now: func() time.Time { return now }})
	job, err := s.Start(ctx, nil, "manual")
	if err != nil {
		t.Fatal(err)
	}
	wait(t, s, job.ID)
	want := now.Add(-48 * time.Hour)
	// Failed runs are pruned too; skipped hosts record no run.
	if len(rec.cuts) != 2 || !rec.cuts["id-ok-01"].Equal(want) || !rec.cuts["id-down-01"].Equal(want) {
		t.Errorf("cut-offs %v, want %s for ok-01 and down-01", rec.cuts, want)
	}
}

func TestScanIngests(t *testing.T) {
	st, coll, _ := setup(t, map[string]store.KeyStatus{"ok-01": store.KeyConfirmed, "down-01": store.KeyConfirmed})
	ctx := context.Background()
	// The fake hosts' snapshots say 2026-12-03T10:00:00Z: their clocks are
	// a day behind the server's.
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	var changedMu sync.Mutex
	changed := map[string]int{}
	s := New(ctx, st, coll, quiet, Options{Now: func() time.Time { return now }, Ingest: ingest.New(st, quiet, ingest.Options{}),
		Changed: func(id string) { changedMu.Lock(); changed[id]++; changedMu.Unlock() }})
	job, _ := s.Start(ctx, nil, "manual")
	r := byName(wait(t, s, job.ID))
	changedMu.Lock()
	if changed["id-ok-01"] != 1 || changed["id-down-01"] != 1 {
		t.Errorf("findings not recomputed after the scans: %v", changed)
	}
	changedMu.Unlock()
	for _, id := range []string{"id-ok-01", "id-down-01"} {
		a, err := st.AssetByHost(ctx, id)
		if err != nil || !a.LastSeen.Equal(now) || a.CollectedAt.Format(time.RFC3339) != "2026-12-03T10:00:00Z" || a.ClockSkew != -24*time.Hour {
			t.Fatalf("%s: asset %+v %v", id, a, err)
		}
	}
	if w := r["ok-01"].Warnings; len(w) != 1 || !strings.Contains(w[0], "24h0m0s behind the server's") {
		t.Errorf("warnings %v", w)
	}

	// down-01 becomes unreachable: its coverage fails, its data stays.
	coll.mu.Lock()
	coll.fail["down-01"] = errors.New("down-01: cannot reach the host: connection refused")
	coll.mu.Unlock()
	job, _ = s.Start(ctx, nil, "manual")
	r = byName(wait(t, s, job.ID))
	if r["down-01"].Status != StatusFailed {
		t.Fatalf("results %+v", r)
	}
	cov, _ := st.CoverageByHost(ctx, "id-down-01")
	if len(cov) != 1 || cov[0].Status != "failed" || cov[0].Failures != 1 || !strings.Contains(cov[0].Error, "host not collected: down-01: cannot reach") {
		t.Errorf("coverage %+v", cov)
	}
	// ok-01 delivered the same snapshot again: a duplicate, nothing changes.
	if r["ok-01"].Status != StatusOK {
		t.Errorf("ok-01 %+v", r["ok-01"])
	}
}

// TestScanAfterClockStepsBack: the server's clock steps back after an
// ingest, so the next scan finishes "before" it. The scan is newer and is
// ingested and stored, not refused as older (ADR 0007, amendment of
// 2026-12-21).
func TestScanAfterClockStepsBack(t *testing.T) {
	st, coll, _ := setup(t, map[string]store.KeyStatus{"ok-01": store.KeyConfirmed})
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	earlier := []byte(strings.Replace(snap, "2026-12-03T10:00:00Z", "2026-12-03T09:00:00Z", 1))
	in := ingest.New(st, quiet, ingest.Options{})
	if _, err := in.Ingest(ctx, "id-ok-01", earlier, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordScan(ctx, store.ScanRun{HostID: "id-ok-01", Trigger: "manual", Status: "ok"},
		&store.Snapshot{HostID: "id-ok-01", JSON: earlier}); err != nil {
		t.Fatal(err)
	}
	s := New(ctx, st, coll, quiet, Options{Ingest: in, Now: func() time.Time { return now }})
	job, _ := s.Start(ctx, nil, "manual")
	if r := byName(wait(t, s, job.ID)); r["ok-01"].Status != StatusOK {
		t.Fatalf("result %+v", r["ok-01"])
	}
	if got, _ := st.LatestSnapshot(ctx, "id-ok-01"); string(got.JSON) != snap {
		t.Error("the scan's snapshot was not stored")
	}
	if a, err := st.AssetByHost(ctx, "id-ok-01"); err != nil || !a.LastSeen.Equal(now) {
		t.Errorf("asset %+v %v", a, err)
	}
}

// An archived host is never contacted: not in a scan of all hosts, and
// skipped with the reason when named.
func TestScanSkipsArchivedHosts(t *testing.T) {
	st, coll, _ := setup(t, map[string]store.KeyStatus{"ok-01": store.KeyConfirmed, "old-01": store.KeyConfirmed})
	ctx := context.Background()
	if _, err := st.ArchiveHost(ctx, "old-01", store.AuditEntry{At: time.Now(), Actor: "t", Action: "host.archive"}); err != nil {
		t.Fatal(err)
	}
	s := New(ctx, st, coll, quiet, Options{})
	job, _ := s.Start(ctx, nil, "manual")
	if r := byName(wait(t, s, job.ID)); len(r) != 1 || r["ok-01"].Status != StatusOK {
		t.Errorf("scan of all hosts: %+v", r)
	}
	job, _ = s.Start(ctx, []string{"old-01"}, "manual")
	if r := byName(wait(t, s, job.ID)); r["old-01"].Status != StatusSkipped || !strings.Contains(r["old-01"].Error, "archived") {
		t.Errorf("named archived host: %+v", r)
	}
	coll.mu.Lock()
	defer coll.mu.Unlock()
	if coll.calls["old-01"] != 0 {
		t.Error("an archived host was contacted")
	}
}

// The hints of skipped hosts start the CLI the way it runs where the server
// runs (cli_command), e.g. through docker compose exec.
func TestSkipReasonNamesTheCLI(t *testing.T) {
	const cli = "docker compose exec provenum provenum"
	for status, want := range map[store.KeyStatus]string{
		store.KeyPending:  "`" + cli + " hosts confirm-key web-01`",
		store.KeyMismatch: "`" + cli + " hosts confirm-key web-01`",
	} {
		if got := skipReason(store.Host{Name: "web-01", KeyStatus: status}, cli); !strings.Contains(got, want) {
			t.Errorf("%s: %q", status, got)
		}
	}
	st, coll, _ := setup(t, map[string]store.KeyStatus{"new-01": store.KeyPending})
	s := New(context.Background(), st, coll, quiet, Options{CLI: cli})
	job, err := s.Start(context.Background(), nil, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if r := byName(wait(t, s, job.ID)); !strings.Contains(r["new-01"].Error, cli+" hosts confirm-key new-01") {
		t.Errorf("%+v", r)
	}
}
