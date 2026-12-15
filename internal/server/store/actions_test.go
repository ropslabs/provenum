package store

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestApplyActions(t *testing.T) {
	s, _ := openTest(t)
	ctx := t.Context()
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	up := Action{Key: "package-upgrade:Debian:bookworm:openssl", Kind: ActionPackageUpgrade, Title: "Upgrade openssl · web-01",
		Effect: "closes 1 of 2 CVEs", Priority: 1, Reasons: []string{"CVE-2099-0042: EPSS 0.62 (2026-12-07)"}, Closes: 1, Advisories: 2, InUse: 1,
		Targets: []ActionTarget{{HostID: "id-web-01", Priority: 1, Findings: []int64{10}, Detail: []string{"libssl3 1.0 → 1.1"},
			Packages: []PackageUpgrade{{Name: "libssl3", Arch: "amd64", From: "1.0", To: "1.1"}}}}}
	mig := Action{Key: "os-migration:debian:11", Kind: ActionOSMigration, Title: "Migrate old-01", Priority: 1,
		Targets: []ActionTarget{{HostID: "id-old-01", Priority: 1}}}
	restart := Action{Key: "service-restart:id-web-01", Kind: ActionServiceRestart, Title: "Restart cron.service on web-01",
		Priority: 3, Impact: []string{"restart: cron.service"}, Targets: []ActionTarget{{HostID: "id-web-01", Priority: 3}}}

	ch, err := s.ApplyActions(ctx, []Action{up, mig, restart}, nil, t0)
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
		!slices.Equal(a.Reasons, up.Reasons) || a.Title != up.Title || a.Effect != up.Effect {
		t.Errorf("stored %+v", a)
	}

	// The same again: nothing changes.
	if ch, err := s.ApplyActions(ctx, []Action{up, mig, restart}, nil, t0.Add(time.Hour)); err != nil || ch != (ActionChanges{}) {
		t.Fatalf("same: %+v %v", ch, err)
	}

	// Only the effect changes: the action changes.
	upEffect := up
	upEffect.Effect = "closes 2 of 2 CVEs"
	if ch, err := s.ApplyActions(ctx, []Action{upEffect, mig, restart}, nil, t0.Add(time.Hour)); err != nil || ch != (ActionChanges{Changed: 1}) {
		t.Fatalf("effect: %+v %v", ch, err)
	}
	if a, err := s.ActionByID(ctx, ActionID(up.Key)); err != nil || a.Effect != upEffect.Effect {
		t.Errorf("effect: %+v %v", a, err)
	}

	// A host more for the upgrade, the migration done, restart unchanged.
	up2 := up
	up2.Targets = append(slices.Clone(up.Targets), ActionTarget{HostID: "id-web-02", Priority: 3})
	ch, err = s.ApplyActions(ctx, []Action{up2, restart}, nil, t0.Add(2*time.Hour))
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
	ch, err = s.ApplyActions(ctx, []Action{up2, restart, mig}, nil, t0.Add(3*time.Hour))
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
	if _, err := s.ApplyActions(ctx, []Action{up, up}, nil, t0); err == nil {
		t.Error("a key twice must fail")
	}
}

func TestActionID(t *testing.T) {
	id := ActionID("package-upgrade:Debian:bookworm:openssl")
	if len(id) != 12 || id[0] != 'a' || id != ActionID("package-upgrade:Debian:bookworm:openssl") || id == ActionID("x") {
		t.Errorf("%q", id)
	}
}

// A recompute of some groups and hosts closes only the actions in its
// scope; the counts include only actions with an active target.
func TestApplyActionsInScope(t *testing.T) {
	s, _ := openTest(t)
	ctx := t.Context()
	at := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for _, name := range []string{"web-01", "db-01"} {
		h := Host{ID: "id-" + name, Name: name, Address: name, Port: 22, User: "provenum", Mode: ModeSSHInstalled,
			KeyStatus: KeyPending, CreatedAt: at, UpdatedAt: at}
		if err := s.CreateHost(ctx, h, AuditEntry{Actor: "t", Action: "host.create", At: at}); err != nil {
			t.Fatal(err)
		}
	}
	ssl := Action{Key: "package-upgrade:Debian:bookworm:openssl", Kind: ActionPackageUpgrade, Title: "openssl", Priority: 0,
		Targets: []ActionTarget{{HostID: "id-web-01"}, {HostID: "id-db-01", Priority: 2}}} // an alert on web-01 only
	vim := Action{Key: "package-upgrade:Debian:bookworm:vim", Kind: ActionPackageUpgrade, Title: "vim", Priority: 2,
		Targets: []ActionTarget{{HostID: "id-db-01"}}}
	restart := Action{Key: "service-restart:id-db-01", Kind: ActionServiceRestart, Title: "restart", Priority: 3,
		Targets: []ActionTarget{{HostID: "id-db-01"}}}
	if _, err := s.ApplyActions(ctx, []Action{ssl, vim, restart}, nil, at); err != nil {
		t.Fatal(err)
	}
	c, err := s.ActionCounts(ctx)
	if err != nil || !reflect.DeepEqual(c, ActionCounts{Open: 3, ByPriority: [4]int{1, 0, 1, 1}, Hosts: 2, AlertHosts: 1,
		AlertHostIDs: []string{"id-web-01"}}) {
		t.Fatalf("counts %+v %v", c, err)
	}

	// Only openssl was recomputed, and it is gone: vim and the restart stay.
	onlySSL := func(key string) bool { return key == ssl.Key }
	ch, err := s.ApplyActions(ctx, nil, onlySSL, at.Add(time.Minute))
	if err != nil || ch != (ActionChanges{Closed: 1}) {
		t.Fatalf("scoped: %+v %v", ch, err)
	}
	if _, err := s.ApplyActions(ctx, []Action{vim}, onlySSL, at); err == nil {
		t.Error("an action outside the scope was accepted")
	}

	// db-01 archived: its actions are not counted.
	if _, err := s.ArchiveHost(ctx, "db-01", AuditEntry{Actor: "t", Action: "host.archive", At: at}); err != nil {
		t.Fatal(err)
	}
	if c, err := s.ActionCounts(ctx); err != nil || !reflect.DeepEqual(c, ActionCounts{}) {
		t.Errorf("counts after archive %+v %v", c, err)
	}

	if _, _, err := s.Overview(ctx, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("overview before the first: %v", err)
	}
	if err := s.PutOverview(ctx, []byte(`{"s":1}`), []byte(`{"a":1}`), at); err != nil {
		t.Fatal(err)
	}
	if data, when, err := s.Overview(ctx, true); err != nil || string(data) != `{"a":1}` || !when.Equal(at) {
		t.Errorf("overview %s %s %v", data, when, err)
	}
	if data, _, err := s.Overview(ctx, false); err != nil || string(data) != `{"s":1}` {
		t.Errorf("summary %s %v", data, err)
	}
	got, err := s.ActionsBrief(ctx, true)
	// Closed actions come last.
	if err != nil || len(got) != 3 || got[2].Key != ssl.Key || len(got[2].Targets) != 2 || got[2].Targets[1].HostID != "id-db-01" {
		t.Errorf("brief %+v %v", got, err)
	}
}
