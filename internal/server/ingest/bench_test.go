package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// bigSnapshot is a busy host: 2,000 packages, 150 units and 20 containers
// with 300 packages each.
func bigSnapshot(at time.Time, version string) []byte {
	pkgs := func(prefix string, n int) []model.Package {
		out := make([]model.Package, n)
		for i := range out {
			name := fmt.Sprintf("%s%04d", prefix, i)
			out[i] = model.Package{Name: name, Arch: "amd64", Version: "1.0-" + version, SourceName: name, SourceVersion: "1.0-" + version, Status: "installed", Want: "install"}
		}
		return out
	}
	s := model.Snapshot{Schema: 1, CollectedAt: at, Packages: pkgs("lib", 2000)}
	for _, n := range []string{"host", "osrelease", "kernel", "dpkg", "systemd", "containers.docker", "containerpkgs"} {
		s.Collectors = append(s.Collectors, model.CollectorRun{Name: n, Status: model.StatusOK})
	}
	for i := range 150 {
		s.Units = append(s.Units, model.Unit{Name: fmt.Sprintf("svc%03d.service", i), Type: "service", ActiveState: "active", SubState: "running"})
	}
	for i := range 20 {
		s.Containers = append(s.Containers, model.Container{ID: fmt.Sprintf("c%011d", i), Name: fmt.Sprintf("app-%d", i), Runtime: "docker",
			Image: "example/app:1", State: "running",
			Inventory: &model.ContainerInventory{Status: model.StatusOK, OS: &model.OSRelease{ID: "debian", VersionID: "12"}, Packages: pkgs("ctr", 300)}})
	}
	b, _ := json.Marshal(s)
	return b
}

func BenchmarkIngest(b *testing.B) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(b.TempDir(), "p.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	in := New(st, quiet, Options{})
	t0 := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	newHost := func(i int) string {
		id := fmt.Sprintf("h%d", i)
		if err := st.CreateHost(ctx, store.Host{ID: id, Name: id, Address: id, Port: 22, User: "u", Mode: store.ModeSSHInstalled,
			KeyStatus: store.KeyPending, CreatedAt: t0, UpdatedAt: t0}, store.AuditEntry{Actor: "b", Action: "x"}); err != nil {
			b.Fatal(err)
		}
		return id
	}
	b.Run("first", func(b *testing.B) {
		raw := bigSnapshot(t0, "1")
		for i := 0; b.Loop(); i++ {
			if _, err := in.Ingest(ctx, newHost(i), raw, t0); err != nil {
				b.Fatal(err)
			}
		}
	})
	id := newHost(-1)
	if _, err := in.Ingest(ctx, id, bigSnapshot(t0, "1"), t0); err != nil {
		b.Fatal(err)
	}
	b.Run("unchanged", func(b *testing.B) {
		for i := 0; b.Loop(); i++ {
			at := t0.Add(time.Duration(i+1) * time.Minute)
			if _, err := in.Ingest(ctx, id, bigSnapshot(at, "1"), at); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("all-upgraded", func(b *testing.B) {
		for i := 0; b.Loop(); i++ {
			at := t0.Add(time.Duration(i+1) * time.Hour)
			if _, err := in.Ingest(ctx, id, bigSnapshot(at, fmt.Sprint(i+2)), at); err != nil {
				b.Fatal(err)
			}
		}
	})
}
