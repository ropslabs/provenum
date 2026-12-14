package store

import (
	"context"
	"testing"
)

// TestHostCounts: containers, running containers and active services per
// host; a host without workloads is absent (not collected, not zero).
func TestHostCounts(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	addAsset(t, s, "web-01", "debian", "bookworm")
	addAsset(t, s, "db-01", "debian", "bookworm")
	err := s.Ingest(ctx, "id-web-01", func(Inventory) (*InventoryChanges, error) {
		return &InventoryChanges{Asset: Asset{HostID: "id-web-01", OSID: "debian", OSCodename: "bookworm", FirstSeen: t0, LastSeen: t0},
			Workloads: []Workload{
				{Kind: WorkloadContainer, Key: "docker/c1", Name: "web", State: "running", FirstSeen: t0},
				{Kind: WorkloadContainer, Key: "docker/c2", Name: "old", State: "exited", FirstSeen: t0},
				{Kind: WorkloadUnit, Key: "nginx.service", Name: "nginx.service", UnitType: "service", State: "active", FirstSeen: t0},
				{Kind: WorkloadUnit, Key: "cron.service", Name: "cron.service", UnitType: "service", State: "failed", FirstSeen: t0},
				{Kind: WorkloadUnit, Key: "apt-daily.timer", Name: "apt-daily.timer", UnitType: "timer", State: "active", FirstSeen: t0},
			}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.HostCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if c := got["id-web-01"]; c != (HostCounts{Containers: 2, Running: 1, Services: 1}) {
		t.Errorf("web-01: %+v", c)
	}
	if _, ok := got["id-db-01"]; ok {
		t.Errorf("db-01 without workloads: %+v", got["id-db-01"])
	}
}

// TestAllHostUpdates: the summary of pending updates from the match state;
// a host whose updates were not computed is absent.
func TestAllHostUpdates(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	addAsset(t, s, "web-01", "debian", "bookworm")
	addAsset(t, s, "ubuntu-01", "ubuntu", "noble")
	for id, u := range map[string]*HostUpdates{"id-web-01": {Packages: 3, Reboot: true, Restart: []string{"nginx.service"}}, "id-ubuntu-01": nil} {
		err := s.MatchHost(ctx, id, func(MatchView) (*FindingChanges, error) {
			return &FindingChanges{State: MatchState{HostID: id, ComputedAt: t0, Status: MatchMatched, Pending: HostPending{Updates: u}}}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.AllHostUpdates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if u := got["id-web-01"]; u == nil || u.Packages != 3 || !u.Reboot || len(u.Restart) != 1 {
		t.Errorf("web-01: %+v", u)
	}
	if u, ok := got["id-ubuntu-01"]; ok {
		t.Errorf("ubuntu-01: %+v", u)
	}
}
