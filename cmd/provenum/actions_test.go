package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/store"
)

func TestActionsCmd(t *testing.T) {
	var st *store.SQLite
	startAPIFull(t, tableKeys{}, nil, func(s *store.SQLite, _ *api.Options) { st = s })
	out, err := cli(t, "", "actions")
	if err != nil || out != "No alerts.\nRoutine updates: none pending.\n" {
		t.Fatalf("empty: %v\n%s", err, out)
	}
	if _, err := actiontest.Seed(t.Context(), st, time.Now().UTC().Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
	out, err = cli(t, "", "actions")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"P0  Upgrade policykit-1 · 2 Debian bookworm hosts\n    closes 1 CVE, 1 known exploited\n",
		"package-upgrade · web-01, web-02\n\n",
		"P0  Add security repository bookworm-security · db-01\n    2 fixes waiting\n",
		"apt-sources (add-security) · db-01\n",
		"P1  Upgrade openssl · 2 Debian bookworm hosts\n    closes 1 CVE\n",
		"    impact: restart after the upgrade: nginx.service\n",
		"3 open alerts: 2 P0, 1 P1. Details: provenum actions show ID\n",
		// Routine updates after the alerts (ADR 0015).
		"\nRoutine updates (apt upgrade), 4 hosts:\n" +
			"  db-01 · add security repository bookworm-security, then apt upgrade\n" +
			"  web-01 · 2 packages pending · then restart nginx.service\n" +
			"  web-02 · 2 packages pending\n" +
			"  app-01 · pending updates unknown: package lists unknown (aptsources failed)\n" +
			"The actions behind them: provenum actions --priority P2,P3\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	// The actions behind the routine updates, on request; no routine lines
	// then.
	out, err = cli(t, "", "actions", "--priority", "all")
	if err != nil || strings.Contains(out, "Routine updates") || !strings.HasSuffix(out, "\n3 open actions: 2 P0, 1 P1. Details: provenum actions show ID\n") {
		t.Errorf("all priorities: %v\n%s", err, out)
	}
	out, err = cli(t, "", "actions", "--host", "web-02")
	if err != nil || !strings.HasSuffix(out, "Routine updates (apt upgrade), 1 host:\n  web-02 · 2 packages pending\n"+
		"The actions behind them: provenum actions --priority P2,P3\n") {
		t.Errorf("host: %v\n%s", err, out)
	}
	out, err = cli(t, "", "actions", "--priority", "P1", "--host", "web-02")
	if err != nil || strings.Count(out, "\nP") != 0 || !strings.HasPrefix(out, "P1  Upgrade openssl") {
		t.Errorf("filtered: %v\n%s", err, out)
	}
	id := strings.Fields(strings.Split(out, "\n")[2])[0] // title, effect, then the ID

	out, err = cli(t, "", "actions", "show", id)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"2 hosts:\n  P1  web-01  used by nginx.service\n        libssl3 " + actiontest.OpenSSLOld + " → " + actiontest.OpenSSLFix + "\n",
		"  P3  web-02  not in use by a running process\n",
		"Evidence: provenum actions show " + id + " --raw\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show: missing %q", want)
		}
	}

	out, err = cli(t, "", "actions", "show", id, "--raw")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Evidence (2 findings):\n",
		"  P1  CVE-2099-0042 · openssl on web-01 · fix_available\n",
		"      Debian:bookworm: installed " + actiontest.OpenSSLOld + ", fixed in " + actiontest.OpenSSLFix + "\n",
		"      libssl3:amd64 " + actiontest.OpenSSLOld + ", apt candidate " + actiontest.OpenSSLFix + "\n",
		"      priority: EPSS 0.62 (2026-12-07), alert threshold 0.50\n                Debian urgency: medium\n                used by nginx.service\n",
		"      data: EPSS 0.62 (percentile 0.97, 2026-12-07)\n",
		"      links: https://security-tracker.debian.org/tracker/CVE-2099-0042\n",
		"not in use by a running process (P2 → P3)",
		"Data sources:\n  Debian Security Tracker",
		"FIRST Exploit Prediction Scoring System (EPSS), www.first.org/epss",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("raw: missing %q", want)
		}
	}

	// KEV evidence carries CISA's texts.
	out, err = cli(t, "", "actions", "--kind", "package-upgrade", "--priority", "P0")
	if err != nil || !strings.HasPrefix(out, "P0  Upgrade policykit-1") {
		t.Fatalf("polkit: %v\n%s", err, out)
	}
	out, err = cli(t, "", "actions", "show", strings.Fields(strings.Split(out, "\n")[2])[0], "--raw")
	if err != nil || !strings.Contains(out, "      data: CISA KEV since 2022-06-27\n            CISA: Apply updates per vendor instructions.\n") {
		t.Errorf("polkit raw: %v\n%s", err, out)
	}

	if _, err := cli(t, "", "actions", "show", "a0000000000"); err == nil || !strings.Contains(err.Error(), "no such action") {
		t.Errorf("unknown: %v", err)
	}
	if _, err := cli(t, "", "actions", "--priority", "P9"); err == nil || !strings.Contains(err.Error(), "P0 to P3") {
		t.Errorf("bad priority: %v", err)
	}
}

// TestActionsCmdContainers: a running container whose image has a fix in
// its distribution is an image action in the queue, its targets the
// containers; `actions show` lists them with their digests and the
// evidence names the container.
func TestActionsCmdContainers(t *testing.T) {
	var st *store.SQLite
	startAPIFull(t, tableKeys{}, nil, func(s *store.SQLite, _ *api.Options) { st = s })
	now := time.Now().UTC().Truncate(time.Second)
	fl, err := actiontest.Seed(t.Context(), st, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := actiontest.SeedContainers(t.Context(), st, now, fl); err != nil {
		t.Fatal(err)
	}
	id := store.ActionID("image-refresh:app:1.0")
	action := "P0  Pull and recreate app:1.0 · app on web-02\n" +
		"    closes 1 CVE, 1 known exploited\n" +
		"    " + id + " · image-refresh · web-02\n"
	out, err := cli(t, "", "actions")
	if err != nil || !strings.Contains(out, action) || strings.Contains(out, "Containers,") ||
		!strings.Contains(out, "4 open alerts: 3 P0, 1 P1.") {
		t.Errorf("queue: %v\n%s", err, out)
	}
	if out, err := cli(t, "", "actions", "--host", "web-01"); err != nil || strings.Contains(out, "app:1.0") {
		t.Errorf("another host: %v\n%s", err, out)
	}
	if out, err := cli(t, "", "actions", "--kind", "image-refresh"); err != nil || !strings.HasPrefix(out, action) {
		t.Errorf("by kind: %v\n%s", err, out)
	}
	out, err = cli(t, "", "actions", "show", id, "--raw")
	if err != nil || !strings.Contains(out, "\n1 container:\n  P0  web-02/app\n        digest sha256:c1c1c1c1c1c1\n        policykit-1 (Debian bookworm): 1 CVE fixed\n") ||
		!strings.Contains(out, "why: in CISA KEV since 2022-06-27\n") || !strings.Contains(out, "upstream image (not in images.own)") ||
		!strings.Contains(out, " · policykit-1 on web-02/app (container) · fix_published\n") ||
		!strings.Contains(out, "in a container: the use of its packages is not recorded") {
		t.Errorf("show: %v\n%s", err, out)
	}
	out, err = cli(t, "", "actions", "--summary")
	if err != nil || !strings.Contains(out, "Alerts: 3 P0, 1 P1 on 3 hosts. Queue: provenum actions\n") {
		t.Errorf("summary: %v\n%s", err, out)
	}
}
