package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

func TestHostsUpdatesCmd(t *testing.T) {
	st := startAPIFull(t, tableKeys{}, nil, nil)
	if _, err := actiontest.Seed(t.Context(), st, time.Now().UTC().Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
	out, err := cli(t, "", "hosts", "updates", "web-01")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"web-01: 2 pending updates, 2 with security fixes\n",
		"libssl3  " + actiontest.OpenSSLOld,
		"pkexec   " + actiontest.PolkitOld,
		"1 advisory (1 KEV)",
		"\nAfterwards: restart nginx.service.\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if out, _ := cli(t, "", "hosts", "updates", "app-01"); out != "app-01: pending updates unknown: package lists unknown (aptsources failed).\n" {
		t.Errorf("app-01:\n%s", out)
	}
	if out, _ := cli(t, "", "hosts", "updates", "db-01"); out != "db-01: up to date (no pending updates).\n" {
		t.Errorf("db-01:\n%s", out)
	}
	if out, err := cli(t, "", "hosts", "updates", "--json", "web-01"); err != nil || !strings.Contains(out, `"security": 2`) {
		t.Errorf("json: %v %s", err, out)
	}
}

// Outdated package lists offer nothing newer: no pending updates is
// unknown, never "up to date"; with some, more may be pending (drill
// 2026-12-17).
func TestPrintUpdatesOutdatedLists(t *testing.T) {
	var b strings.Builder
	l := api.UpdatesResponse{Updates: []match.Update{}, ListsOutdated: "apt lists 199 days old"}
	if err := printUpdates(&b, "snapshot12", l, false); err != nil {
		t.Fatal(err)
	}
	if want := "snapshot12: pending updates unknown: apt lists 199 days old; refresh package lists, then scan again.\n"; b.String() != want {
		t.Errorf("none pending:\n%s", b.String())
	}
	b.Reset()
	l.Updates = []match.Update{{PendingUpdate: store.PendingUpdate{Name: "tzdata", Arch: "all", Installed: "2025a-1", Candidate: "2025b-1"}}}
	if err := printUpdates(&b, "snapshot12", l, false); err != nil {
		t.Fatal(err)
	}
	if want := "Note: apt lists 199 days old: more updates may be pending; refresh package lists, then scan again.\n"; !strings.Contains(b.String(), want) {
		t.Errorf("some pending:\n%s", b.String())
	}
}

// A phased update (Ubuntu) is pending, as apt list --upgradable lists it,
// and marked: apt upgrade may hold it back.
func TestPrintUpdatesPhased(t *testing.T) {
	var b strings.Builder
	pct := 15
	l := api.UpdatesResponse{SecurityUnknown: "not matched yet", Updates: []match.Update{
		{PendingUpdate: store.PendingUpdate{Name: "libssl3t64", Arch: "amd64", Installed: "3.0.13-0ubuntu3.16", Candidate: "3.0.13-0ubuntu3.17", Phased: &pct}},
		{PendingUpdate: store.PendingUpdate{Name: "tzdata", Arch: "all", Installed: "2025a-1", Candidate: "2025b-1"}},
	}}
	if err := printUpdates(&b, "ubuntu-01", l, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ubuntu-01: 2 pending updates (1 phased: apt upgrade may hold it back);", "3.0.13-0ubuntu3.17 (phased 15%)"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in\n%s", want, b.String())
		}
	}
}
