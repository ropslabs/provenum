package store

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestApplyActions(t *testing.T) {
	s, _ := openTest(t)
	ctx := t.Context()
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	up := Action{Key: "package-upgrade:Debian:bookworm:openssl", Kind: ActionPackageUpgrade, Title: "Upgrade openssl on web-01",
		Priority: 1, Reasons: []string{"CVE-2099-0042: EPSS 0.42 (2026-12-07)"}, Closes: 1, Advisories: 2, InUse: 1,
		Targets: []ActionTarget{{HostID: "id-web-01", Priority: 1, Findings: []int64{10}, Detail: []string{"libssl3 1.0 → 1.1"},
			Packages: []PackageUpgrade{{Name: "libssl3", Arch: "amd64", From: "1.0", To: "1.1"}}}}}
	mig := Action{Key: "os-migration:debian:11", Kind: ActionOSMigration, Title: "Migrate old-01", Priority: 1,
		Targets: []ActionTarget{{HostID: "id-old-01", Priority: 1}}}
	restart := Action{Key: "service-restart:id-web-01", Kind: ActionServiceRestart, Title: "Restart cron.service on web-01",
		Priority: 3, Impact: []string{"restart: cron.service"}, Targets: []ActionTarget{{HostID: "id-web-01", Priority: 3}}}

	ch, err := s.ApplyActions(ctx, []Action{up, mig, restart}, t0)
	if err != nil || ch != (ActionChanges{Opened: 3}) {
		t.Fatalf("first: %+v %v", ch, err)
	}
	got, err := s.Actions(ctx, false)
	if err != nil || len(got) != 3 {
		t.Fatalf("%+v %v", got, err)
	}
	// Ordered by priority, then use, then targets.
	if got[0].Key != up.Key || got[1].Key != mig.Key || got[2].Key != restart.Key {
		t.Errorf("order %q %q %q", got[0].Key, got[1].Key, got[2].Key)
	}
	a := got[0]
	if a.ID != ActionID(up.Key) || a.Status != ActionOpen || !a.OpenedAt.Equal(t0) || a.Closes != 1 || a.Advisories != 2 ||
		!slices.Equal(a.Targets[0].Detail, up.Targets[0].Detail) || !slices.Equal(a.Targets[0].Packages, up.Targets[0].Packages) ||
		!slices.Equal(a.Reasons, up.Reasons) {
		t.Errorf("stored %+v", a)
	}

	// The same again: nothing changes.
	if ch, err := s.ApplyActions(ctx, []Action{up, mig, restart}, t0.Add(time.Hour)); err != nil || ch != (ActionChanges{}) {
		t.Fatalf("same: %+v %v", ch, err)
	}

	// A host more for the upgrade, the migration done, restart unchanged.
	up2 := up
	up2.Targets = append(slices.Clone(up.Targets), ActionTarget{HostID: "id-web-02", Priority: 3})
	ch, err = s.ApplyActions(ctx, []Action{up2, restart}, t0.Add(2*time.Hour))
	if err != nil || ch != (ActionChanges{Changed: 1, Closed: 1}) {
		t.Fatalf("change: %+v %v", ch, err)
	}
	a, err = s.ActionByID(ctx, ActionID(up.Key))
	if err != nil || len(a.Targets) != 2 || !a.OpenedAt.Equal(t0) || !a.UpdatedAt.Equal(t0.Add(2*time.Hour)) {
		t.Errorf("changed: %+v %v", a, err)
	}
	m, err := s.ActionByID(ctx, ActionID(mig.Key))
	if err != nil || m.Status != ActionClosed || !m.ClosedAt.Equal(t0.Add(2*time.Hour)) {
		t.Errorf("closed: %+v %v", m, err)
	}
	if open, _ := s.Actions(ctx, false); len(open) != 2 {
		t.Errorf("open: %d", len(open))
	}
	if all, _ := s.Actions(ctx, true); len(all) != 3 || all[2].Key != mig.Key {
		t.Errorf("all: %+v", all)
	}

	// Needed again: reopens with the same ID.
	ch, err = s.ApplyActions(ctx, []Action{up2, restart, mig}, t0.Add(3*time.Hour))
	if err != nil || ch != (ActionChanges{Opened: 1}) {
		t.Fatalf("reopen: %+v %v", ch, err)
	}
	m, err = s.ActionByID(ctx, ActionID(mig.Key))
	if err != nil || m.Status != ActionOpen || !m.ClosedAt.IsZero() || !m.OpenedAt.Equal(t0.Add(3*time.Hour)) {
		t.Errorf("reopened: %+v %v", m, err)
	}

	if _, err := s.ActionByID(ctx, "a00000000000"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
	if _, err := s.ApplyActions(ctx, []Action{up, up}, t0); err == nil {
		t.Error("a key twice must fail")
	}
}

func TestActionID(t *testing.T) {
	id := ActionID("package-upgrade:Debian:bookworm:openssl")
	if len(id) != 12 || id[0] != 'a' || id != ActionID("package-upgrade:Debian:bookworm:openssl") || id == ActionID("x") {
		t.Errorf("%q", id)
	}
}
