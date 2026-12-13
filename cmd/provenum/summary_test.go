package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/store"
)

func TestActionsSummaryCmd(t *testing.T) {
	var st *store.SQLite
	startAPIFull(t, tableKeys{}, nil, func(s *store.SQLite, _ *api.Options) { st = s })
	out, err := cli(t, "", "actions", "--summary")
	if err != nil || out != "0 hosts: no alerts.\n\nAlerts: none open.\nRoutine: No pending updates\n" {
		t.Fatalf("empty: %v\n%q", err, out)
	}
	if _, err := actiontest.Seed(t.Context(), st, time.Now().UTC().Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
	out, err = cli(t, "", "actions", "--summary")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"4 hosts: 3 alerts (2 P0, 1 P1) on 3 hosts; routine updates on 3 hosts; 2 known exploited vulnerabilities without a fix to install; " +
			"2 published fixes not installable; 8 findings unconfirmed (1 in CISA KEV), to review; 4 hosts with coverage gaps.\n",
		"Unconfirmed: 8 findings on 4 hosts, 1 in CISA KEV, no actions: Debian has not determined yet whether the package is affected (4), " +
			"KEV listed, Debian rates unimportant (likely not the affected configuration) (4). Review: provenum actions --unconfirmed\n",
		"Alerts: 2 P0, 1 P1 on 3 hosts. Queue: provenum actions\n" +
			"Routine: 3 hosts have pending updates → apt upgrade (1 host unknown). Per host: provenum actions\n" +
			"  1 of them then needs a restart or reboot\n" +
			"  1 of them: security repository not configured (no source for bookworm-security)\n",
		"Known exploited (CISA KEV), no fix to install: 2 vulnerabilities on 4 hosts\n" +
			"  1 in libxml2 (Debian bookworm) on app-01, db-01, web-01, web-02 · no fix in Debian yet (Debian urgency: high) · 1 with known ransomware use\n" +
			"  1 in policykit-1 (Debian bookworm) on app-01 · fix not installable: package lists unknown (aptsources failed)\n" +
			"  What CISA says to do: provenum actions --no-fix --raw\n",
		"Not installable: 2 published fixes on 1 host: package lists unknown (aptsources failed) (2)\n",
		"Coverage gaps on 4 hosts:\n  app-01: Package sources could not be read, collector needs root\n" +
			"      Package sources unknown: fixes not checked against them\n",
		"  Details: provenum hosts show HOST\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	// No advisory counts without a fix on the summary (ADR 0015).
	if strings.Contains(out, "Watchlist") || strings.Contains(out, "without a fix on") {
		t.Errorf("no-fix counts on the summary:\n%s", out)
	}
	// Level 0 names no single advisory (ADR 0014), in the text and the JSON.
	if strings.Contains(out, "CVE-") {
		t.Errorf("an advisory ID in the summary:\n%s", out)
	}
	out, err = cli(t, "", "actions", "--summary", "--json")
	var s api.SummaryResponse
	if err != nil || json.Unmarshal([]byte(out), &s) != nil || s.KEV.Advisories != 2 || len(s.KEV.Packages) != 2 || strings.Contains(out, "CVE-") {
		t.Errorf("json: %v %s", err, out)
	}

	out, err = cli(t, "", "actions", "--no-fix")
	if err != nil {
		t.Fatal(err)
	}
	if want := "libxml2 (Debian bookworm) on app-01, db-01, web-01, web-02: 2 advisories without a fix, 1 in CISA KEV, 1 unimportant\n"; !strings.HasPrefix(out, want) ||
		strings.Contains(out, "CVE-") {
		t.Errorf("no-fix:\n%s", out)
	}
	// The old name still works, with a deprecation note (ADR 0015).
	if old, err := cli(t, "", "actions", "--watchlist"); err != nil || !strings.HasPrefix(old, "Flag --watchlist has been deprecated, use --no-fix") ||
		!strings.HasSuffix(old, out) {
		t.Errorf("--watchlist: %v\n%s", err, old)
	}
	// --raw: the IDs, and the known exploited ones with what CISA says (level 3).
	out, err = cli(t, "", "actions", "--no-fix", "--raw")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Known exploited (CISA KEV), no fix to install:\n" +
			"  CVE-2099-0666  libxml2 Use-After-Free Vulnerability\n" +
			"      on app-01, db-01, web-01, web-02 · libxml2 (Debian bookworm) · no fix in Debian yet (Debian urgency: high)\n" +
			"      in CISA KEV since 2099-01-15, known ransomware use, due 2099-02-05\n" +
			"      CISA: " + actiontest.KEVAction + "\n" +
			"      notes: " + actiontest.KEVNotes + "\n",
		"  CVE-2021-4034  Polkit Out-of-Bounds Read and Write\n" +
			"      on app-01 · policykit-1 (Debian bookworm) · fix not installable: package lists unknown (aptsources failed)\n",
		"libxml2 (Debian bookworm) on app-01, db-01, web-01, web-02: 2 advisories without a fix, 1 in CISA KEV, 1 unimportant\n" +
			"    CVE-2099-0666, CVE-2099-0777\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no-fix --raw lacks %q:\n%s", want, out)
		}
	}
	if _, err := cli(t, "", "actions", "--raw"); err == nil || !strings.Contains(err.Error(), "--raw goes with --no-fix") {
		t.Errorf("--raw alone: %v", err)
	}
	// In KEV, Debian rates it unimportant, no fix: for review with the
	// tracker link, not on the KEV list above (decided 2026-12-08).
	out, err = cli(t, "", "actions", "--unconfirmed")
	if want := "libxml2 (Debian bookworm) on app-01, db-01, web-01, web-02: 1 advisory, 1 in CISA KEV, " + actions.KEVUnimportant + "\n" +
		"    tracker: https://security-tracker.debian.org/tracker/" + actiontest.LibxmlKEVMinor + "\n" +
		"    " + actiontest.LibxmlKEVMinor + "\n" +
		"libxml2 (Debian bookworm) on app-01, db-01, web-01, web-02: 1 advisory, Debian has not determined yet whether the package is affected\n" +
		"    Debian has not determined yet whether libxml2 in bookworm is affected\n    CVE-2099-0888\n"; err != nil || !strings.HasPrefix(out, want) ||
		!strings.Contains(out, "\n"+actions.KEVUnimportant+": CISA lists the vulnerability") {
		t.Errorf("unconfirmed: %v\n%s", err, out)
	}
	for _, args := range [][]string{{"--summary", "--no-fix"}, {"--summary", "--host", "web-01"}, {"--no-fix", "--all"},
		{"--unconfirmed", "--summary"}, {"--unconfirmed", "--priority", "P0"}} {
		if _, err := cli(t, "", append([]string{"actions"}, args...)...); err == nil || !strings.Contains(err.Error(), "use one, with no other option") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestPrintNoFixKernel(t *testing.T) {
	var b strings.Builder
	advs := make([]string, 312)
	for i := range advs {
		advs[i] = "CVE-2099-" + strings.Repeat("1", 4)
	}
	w := api.NoFixResponse{Items: []api.NoFixItemInfo{
		{Ecosystem: "Debian:bookworm", Source: "linux", Kernel: true, Host: "web-01", Installed: "6.1.158-1", Hosts: []string{"web-01"},
			Advisories: len(advs), AdvisoryIDs: advs, KEV: 1, Unimportant: 40},
		{Ecosystem: "Debian:bookworm", Source: "tiff", Hosts: []string{"web-01"}, Advisories: 7,
			AdvisoryIDs: []string{"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0004", "CVE-2099-0005", "CVE-2099-0006", "CVE-2099-0007"}},
	}}
	if err := printNoFix(&b, w, true); err != nil {
		t.Fatal(err)
	}
	want := "linux on web-01 (running kernel, source version 6.1.158-1, Debian bookworm): 312 advisories without a fix, 1 in CISA KEV, 40 unimportant\n" +
		"tiff (Debian bookworm) on web-01: 7 advisories without a fix\n" +
		"    CVE-2099-0001, CVE-2099-0002, CVE-2099-0003, CVE-2099-0004, CVE-2099-0005 and 2 more (--json lists them)\n"
	if !strings.HasPrefix(b.String(), want) {
		t.Errorf("got\n%s", b.String())
	}
}

func TestPrintSecuritySupport(t *testing.T) {
	var b strings.Builder
	s := api.SummaryResponse{Sentence: "4 hosts: no open actions.",
		SecuritySupportEnded: []api.PackageSupportInfo{
			{Ecosystem: "Debian:bookworm", Source: "libxml2", Details: "Unsuitable", Hosts: []string{"web-01", "web-02"},
				Advisories: 2, KEV: 1},
			{Ecosystem: "Debian:bookworm", Source: "mupdf", Ends: "2026-03-01", Hosts: []string{"web-01"}},
		},
		SecuritySupportEnding: []api.PackageSupportInfo{
			{Ecosystem: "Debian:bookworm", Source: "nodejs", Ends: "2027-01-31", Details: "EOL upstream", Hosts: []string{"app-01"}},
		},
	}
	if err := printSummary(&b, s); err != nil {
		t.Fatal(err)
	}
	want := "4 hosts: no open actions.\n\nAlerts: none open.\n\n" +
		"Debian security support ended, no further fixes (debian-security-support):\n" +
		"  libxml2 (Debian bookworm) on web-01, web-02 · 2 open advisories, 1 in CISA KEV\n" +
		"      date not stated · Unsuitable\n" +
		"  mupdf (Debian bookworm) on web-01 · no open advisories\n" +
		"      ended 2026-03-01\n\n" +
		"Security support ending: nodejs (Debian bookworm) on app-01, ends 2027-01-31 (EOL upstream)\n"
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
}
