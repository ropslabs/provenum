package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/ingest"
	"github.com/ropslabs/provenum/internal/server/store"
)

func TestFleetIsDeterministicAndRealistic(t *testing.T) {
	opt := simOptions{Seed: 7, Containers: 5, FailRate: 0, Drift: 0, Recreate: 0}
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	a, _ := newFleet(opt).host(3, "h").snapshot(at)
	b, _ := newFleet(opt).host(3, "h").snapshot(at)
	if !bytes.Equal(a, b) {
		t.Fatal("the same seed gave different snapshots")
	}
	snap, err := ingest.Parse(a)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(snap.Packages); n < 600 || n >= 1400 {
		t.Errorf("%d host packages", n)
	}
	ctrs, f := 0, newFleet(opt)
	for i := range 200 {
		ctrs += len(f.host(i, "h").containers)
	}
	if avg := float64(ctrs) / 200; avg < 4 || avg > 6 {
		t.Errorf("average containers %.1f, want about 5", avg)
	}
}

func TestFailuresOmitSections(t *testing.T) {
	h := newFleet(simOptions{Seed: 1, Containers: 3, FailRate: 1}).host(0, "h")
	raw, _ := h.snapshot(time.Now())
	var s model.Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	if s.Packages != nil || s.Units != nil || s.Containers != nil || s.Host.Kernel != nil {
		t.Error("a failed collector's section was sent")
	}
	status := map[string]model.CollectorStatus{}
	for _, r := range s.Collectors {
		status[r.Name] = r.Status
	}
	if status["dpkg"] != model.StatusFailed || status["containers.docker"] != model.StatusFailed || status["containerpkgs"] != model.StatusSkipped {
		t.Errorf("statuses %v", status)
	}
}

func TestDriftChangesPackagesAndContainers(t *testing.T) {
	h := newFleet(simOptions{Seed: 2, Containers: 4, Drift: 1, Recreate: 1}).host(0, "h")
	before := append([]model.Package(nil), h.pkgs...)
	ids := []string{}
	for _, c := range h.containers {
		ids = append(ids, c.id)
	}
	h.drift(time.Now())
	changed := 0
	for i := range before {
		if before[i].Version != h.pkgs[i].Version {
			changed++
		}
	}
	if changed == 0 {
		t.Error("no package upgraded")
	}
	for i, c := range h.containers {
		if c.id == ids[i] {
			t.Errorf("container %d not recreated", i)
		}
	}
}

// TestRunAgainstServer runs loadgen once against an in-process server.
func TestRunAgainstServer(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now()
	tok, secret, err := auth.NewToken(auth.NewTokenRequest{Name: "admin", Kind: store.TokenUser, UserID: "u1",
		Scopes: []auth.Scope{auth.ScopeRead, auth.ScopeAdmin}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Bootstrap(ctx, store.Bootstrap{Admin: store.User{ID: "u1", Name: "admin", PasswordHash: "x", CreatedAt: now}, Token: tok,
		SSHKey: store.SSHKey{ID: "k", Name: "default", PublicKey: "ssh-ed25519 AAAA", PrivateEnc: []byte{1}, CreatedAt: now}}); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := httptest.NewServer(api.New(st, log, api.Options{Ingest: ingest.New(st, log, ingest.Options{})}).Handler())
	t.Cleanup(srv.Close)

	var out bytes.Buffer
	o := options{server: srv.URL, token: secret, hosts: 12, prefix: "lg-", interval: time.Minute, once: true, concurrency: 4,
		report: time.Hour, sim: simOptions{Seed: 3, Containers: 3, FailRate: 0.1, Drift: 0.1, Recreate: 0.1},
		measure: 2, settle: time.Millisecond}
	if err := run(ctx, o, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, want := range []string{"uploads=12 http200=12", "settled after ", "GET /api/v1/summary: p50=", "GET /api/v1/actions: p50="} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	o.measure = 0
	assets, _ := st.ListAssets(ctx)
	if len(assets) != 12 {
		t.Errorf("%d assets ingested", len(assets))
	}
	// A second run reuses the hosts (new tokens) and sends newer snapshots.
	o.cleanup = true
	out.Reset()
	if err := run(ctx, o, &out); err != nil || !strings.Contains(out.String(), "purged 12 simulated hosts") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if hosts, _ := st.ListHosts(ctx); len(hosts) != 0 {
		t.Errorf("%d hosts left after cleanup", len(hosts))
	}
}
