package actions

import (
	"slices"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Routine updates (ADR 0015, section 4): one line per host, the sources
// first, then apt upgrade, then the restarts and reboot that follow.
func TestRoutine(t *testing.T) {
	refresh := store.AptIssue{Variant: store.AptRefresh, Reason: "apt lists 9 days old (2026-11-28)", Short: "apt lists 9 days old"}
	security := store.AptIssue{Variant: store.AptAddSecurity, Suite: "bookworm-security",
		Reason: "security repository not configured (no package list for bookworm-security)"}
	hosts := map[string]store.Host{}
	assets := map[string]store.Asset{}
	for _, n := range []string{"web-01", "web-02", "db-01", "old-01", "new-01", "ctr-01", "none-01", "boot-01", "ubu-01"} {
		hosts["id-"+n] = store.Host{ID: "id-" + n, Name: n}
		assets["id-"+n] = store.Asset{HostID: "id-" + n, OSID: "debian"}
	}
	assets["id-ubu-01"] = store.Asset{HostID: "id-ubu-01", OSID: "ubuntu"}
	in := Input{Hosts: hosts, Assets: assets, States: map[string]store.MatchState{
		"id-web-01": {Pending: store.HostPending{Updates: &store.HostUpdates{Packages: 41, Restart: []string{"nginx.service"}},
			Restarts: []store.PendingRestart{{Target: "cron.service"}}}},
		// A restart an alert waits for is the alert's, not routine.
		"id-web-02": {Pending: store.HostPending{Updates: &store.HostUpdates{Packages: 3},
			Restarts: []store.PendingRestart{{Target: "nginx.service"}}}},
		"id-db-01": {Pending: store.HostPending{Updates: &store.HostUpdates{Packages: 2, Reboot: true}}},
		"id-old-01": {Pending: store.HostPending{Updates: &store.HostUpdates{Packages: 0},
			AptSources: []store.AptIssue{refresh, security}}},
		"id-new-01":  {Pending: store.HostPending{Updates: &store.HostUpdates{Packages: 0}}}, // up to date
		"id-ctr-01":  {Pending: store.HostPending{Updates: &store.HostUpdates{Unknown: "package lists unknown (aptsources failed)"}}},
		"id-none-01": {}, // no package inventory: a coverage gap, no line
		"id-boot-01": {Pending: store.HostPending{Updates: &store.HostUpdates{}, Reboot: "/run/reboot-required"}},
		// Not Debian: its pending updates are in the Assets view, but
		// without advisory data nothing tells routine from urgent.
		"id-ubu-01": {Pending: store.HostPending{Updates: &store.HostUpdates{Packages: 7}}},
	}}
	acts := map[string][]store.Action{
		"id-web-02": {{Kind: store.ActionServiceRestart, Priority: P0}},
		"id-web-01": {{Kind: store.ActionServiceRestart, Priority: P3}},
	}
	m := map[string]RoutineHost{}
	for id := range hosts {
		if r, ok := routineHost(in, id, acts[id]); ok {
			m[id] = r
		}
	}
	lines := routineHosts(m)
	var got []string
	for _, r := range lines {
		got = append(got, RoutineLine(r))
	}
	want := []string{
		"old-01 · refresh package lists and add security repository bookworm-security, then apt upgrade",
		"web-01 · 41 packages pending · then restart cron.service, nginx.service",
		"web-02 · 3 packages pending",
		"db-01 · 2 packages pending · then reboot",
		"boot-01 · reboot",
		"ctr-01 · pending updates unknown: package lists unknown (aptsources failed)",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("lines\n%q\nwant\n%q", got, want)
	}
	if r := m["id-db-01"]; r.Reboot != "kernel upgrade" {
		t.Errorf("db-01 reboot %q", r.Reboot)
	}
	if r := m["id-old-01"]; !slices.Equal(r.Sources, []string{"apt lists 9 days old", security.Reason}) {
		t.Errorf("old-01 sources %q", r.Sources)
	}

	c := routineCounts(lines)
	wantC := RoutineCounts{Hosts: 5, Packages: 46, Restart: 1, Reboot: 2, After: 3, Unknown: 1, Sources: []SourceCount{
		{Cause: "apt lists 9 days old", Hosts: 1}, {Cause: security.Reason, Hosts: 1}}}
	if c.Hosts != wantC.Hosts || c.Packages != wantC.Packages || c.Restart != wantC.Restart || c.Reboot != wantC.Reboot || c.After != wantC.After ||
		c.Unknown != wantC.Unknown || !slices.Equal(c.Sources, wantC.Sources) {
		t.Errorf("counts %+v\nwant %+v", c, wantC)
	}
}

func TestRoutineLine(t *testing.T) {
	for _, tc := range []struct {
		r    RoutineHost
		want string
	}{
		{RoutineHost{Host: "a", Packages: 1}, "a · 1 package pending"},
		{RoutineHost{Host: "a", Packages: 7, First: []string{"refresh package lists"}}, "a · refresh package lists, then apt upgrade (7 packages pending)"},
		{RoutineHost{Host: "a", Packages: 7, Restart: []string{"a.service", "b.service", "c.service", "d.service"}, Reboot: "kernel upgrade"},
			"a · 7 packages pending · then restart a.service, b.service, c.service and 1 more and reboot"},
		{RoutineHost{Host: "a", Restart: []string{"bash (pid 900)"}}, "a · restart bash (pid 900)"},
	} {
		if got := RoutineLine(tc.r); got != tc.want {
			t.Errorf("got %q\nwant %q", got, tc.want)
		}
	}
}
