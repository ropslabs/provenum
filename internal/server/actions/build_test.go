package actions

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

var now = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

const bookworm = "Debian:bookworm"

func finding(id int64, host, src, adv, state string, usage store.Usage) store.Finding {
	f := store.Finding{ID: id, HostID: host, Ecosystem: bookworm, Source: src, Advisory: adv, State: state,
		Urgency: "medium", Usage: usage, FixedVersion: "1.1"}
	if state == store.FindingFixAvailable {
		f.Binaries = []store.FindingBinary{{Name: src + "-bin", Arch: "amd64", Version: "1.0", SourceVersion: "1.0", Candidate: "1.1"}}
	}
	return f
}

// fleet: web-01 and web-02 run nginx with openssl, db-01 has sudo (not
// running) and a fixed kernel waiting for a reboot, old-01 runs Debian 11
// past its support, gone-01 is archived.
func fleet() Input {
	hosts := map[string]store.Host{}
	for _, n := range []string{"web-01", "web-02", "db-01", "db-02", "old-01", "soon-01"} {
		hosts["id-"+n] = store.Host{ID: "id-" + n, Name: n}
	}
	debian := func(v, code string) store.Asset {
		return store.Asset{OSID: "debian", OSVersionID: v, OSCodename: code, OSPrettyName: "Debian GNU/Linux " + v + " (" + code + ")"}
	}
	assets := map[string]store.Asset{}
	for id := range hosts {
		assets[id] = debian("12", "bookworm")
	}
	assets["id-old-01"] = debian("11", "bullseye")

	restartFinding := finding(20, "id-web-01", "libxml2", "CVE-2099-0002", store.FindingFixAvailable,
		store.Usage{InUse: store.UsageYes, By: []string{"cron.service"}, Privileged: store.UsageNo})
	restartFinding.Restart = []string{"cron.service"}
	kernel := finding(30, "id-db-01", "linux", "CVE-2099-0042", store.FindingFixAvailable,
		store.Usage{InUse: store.UsageYes, By: []string{store.UsageRunningKernel}})
	kernel.Reboot, kernel.Reasons = true, []string{"fixed kernel 6.1.0-57-amd64 (6.1.192-3) installed, not running: reboot needed"}
	unconfirmed := finding(40, "id-db-01", "openssl", "CVE-2099-0042", store.FindingFixAvailable, inUse)
	unconfirmed.Unconfirmed = "Debian has not determined yet whether openssl in bookworm is affected"
	notInstallable := finding(12, "id-web-02", "openssl", "CVE-2099-0002", store.FindingFixPublished, notInUse)
	notInstallable.Reasons = []string{"security repository not configured (no package list for bookworm-security)"}

	return Input{
		Now: now, Hosts: hosts, Assets: assets, Data: testData(),
		Findings: []store.Finding{
			finding(10, "id-web-01", "openssl", "CVE-2099-0042", store.FindingFixAvailable, inUse),
			finding(11, "id-web-02", "openssl", "CVE-2099-0042", store.FindingFixAvailable, notInUse),
			notInstallable,
			finding(13, "id-web-01", "openssl", "TEMP-0000000-1A2B3C", store.FindingAffected, inUse),
			finding(14, "id-db-01", "policykit-1", "CVE-2021-4034", store.FindingFixAvailable, privileged),
			restartFinding, kernel, unconfirmed,
			finding(50, "id-gone-01", "openssl", "CVE-2099-0042", store.FindingFixAvailable, inUse), // archived
		},
		States: map[string]store.MatchState{
			"id-web-01": {HostID: "id-web-01", Pending: store.HostPending{Restarts: []store.PendingRestart{
				{Target: "bash (pid 900)", Packages: []string{"libfoo1:amd64"}},
				{Target: "cron.service", Packages: []string{"libxml2:amd64"}},
			}}},
			"id-web-02": {HostID: "id-web-02", Pending: store.HostPending{Reboot: "kernel 6.1.0-57-amd64 installed, 6.1.0-56-amd64 running",
				AptSources: []store.AptIssue{{Variant: store.AptAddSecurity, Suite: "bookworm-security",
					Reason: "security repository not configured (no package list for bookworm-security)"}}}},
			"id-db-02": {HostID: "id-db-02", Pending: store.HostPending{Restarts: []store.PendingRestart{
				{Target: "ssh.service", Packages: []string{"libc6:amd64"}}}}},
			"id-old-01": {HostID: "id-old-01", OSSupport: store.OSSupport{Status: store.SupportEnded, Product: "debian", Cycle: "11",
				Ends: "2026-08-31", Reason: "Debian GNU/Linux 11 (bullseye): LTS ended on 2026-08-31 per endoflife.date"}},
			"id-soon-01": {HostID: "id-soon-01", OSSupport: store.OSSupport{Status: store.SupportEnding, Product: "debian", Cycle: "12",
				Ends: "2027-01-31", Reason: "Debian GNU/Linux 12 (bookworm): LTS ends on 2027-01-31 (in 55 days) per endoflife.date"}},
		},
	}
}

func byKey(as []store.Action) map[string]store.Action {
	out := map[string]store.Action{}
	for _, a := range as {
		out[a.Key] = a
	}
	return out
}

func TestBuild(t *testing.T) {
	got := Build(fleet())
	var keys []string
	for _, a := range got {
		keys = append(keys, a.Key)
	}
	// Ordered by priority, then use, then number of targets.
	want := []string{
		"package-upgrade:Debian:bookworm:policykit-1", // P0: KEV, not running, privileged
		"package-upgrade:Debian:bookworm:openssl",     // P1 on web-01; 2 hosts
		"host-reboot:id-db-01",                        // P1: kernel fix installed, EPSS 0.62
		"os-migration:debian:11",                      // P1: support ended
		"service-restart:id-web-01",                   // P2: libxml2 fix not restarted
		"os-migration:debian:12",                      // P2: support ends within 90 days
		"host-reboot:id-web-02",                       // P3: no finding
		"service-restart:id-db-02",                    // P3: no finding
		"apt-sources:add-security:id-web-02",          // P3: CVE-2099-0002 P2, not in use
	}
	if !slices.Equal(keys, want) {
		t.Fatalf("keys\n%q\nwant\n%q", keys, want)
	}
	as := byKey(got)

	up := as["package-upgrade:Debian:bookworm:openssl"]
	if up.Priority != P1 || up.Closes != 1 || up.Advisories != 3 || up.InUse != 1 || len(up.Targets) != 2 {
		t.Errorf("openssl: %+v", up)
	}
	if up.Title != "Upgrade openssl · 2 Debian bookworm hosts" || up.Effect != "closes 1 of 3 advisories" {
		t.Errorf("title %q, effect %q", up.Title, up.Effect)
	}
	wantReasons := []string{
		"EPSS 0.62 (2026-12-07), alert threshold 0.50; Debian urgency: medium (1 of 2 hosts)",
		"used by nginx.service",
	}
	if !slices.Equal(up.Reasons, wantReasons) {
		t.Errorf("reasons\n%q\nwant\n%q", up.Reasons, wantReasons)
	}
	// What it leaves open explains "closes 1 of 3", not the priority.
	wantNotClosed := []string{
		"1 CVE: fix not installable: security repository not configured (no package list for bookworm-security)",
		"1 advisory: no fix in Debian yet",
	}
	if !slices.Equal(up.NotClosed, wantNotClosed) {
		t.Errorf("not closed\n%q\nwant\n%q", up.NotClosed, wantNotClosed)
	}
	if up.Targets[0].HostID != "id-web-01" || up.Targets[0].Priority != P1 || up.Targets[1].Priority != P3 ||
		!slices.Equal(up.Targets[0].Detail, []string{"openssl-bin 1.0 → 1.1"}) || !slices.Equal(up.Targets[0].Findings, []int64{10}) ||
		!slices.Equal(up.Targets[0].Packages, []store.PackageUpgrade{{Name: "openssl-bin", Arch: "amd64", From: "1.0", To: "1.1"}}) {
		t.Errorf("targets %+v", up.Targets)
	}
	if !slices.Equal(up.Impact, []string{"restart after the upgrade: nginx.service"}) {
		t.Errorf("impact %q", up.Impact)
	}

	pk := as["package-upgrade:Debian:bookworm:policykit-1"]
	if pk.Priority != P0 || pk.Title != "Upgrade policykit-1 · db-01" || pk.Effect != "closes 1 CVE, 1 known exploited" ||
		!slices.Contains(pk.Reasons, "in CISA KEV since 2022-06-27") {
		t.Errorf("policykit-1: %+v", pk)
	}

	rs := as["service-restart:id-web-01"]
	if rs.Priority != P2 || rs.Title != "Restart bash (pid 900), cron.service · web-01" || rs.Effect != "activates installed fixes for 1 CVE" ||
		!slices.Equal(rs.Targets[0].Detail, []string{
			"bash (pid 900): replaced files of libfoo1:amd64 (no open finding)",
			"cron.service: replaced files of libxml2:amd64 (1 CVE)",
		}) || !slices.Equal(rs.Targets[0].Findings, []int64{20}) {
		t.Errorf("restart web-01: %+v", rs)
	}
	if r := as["service-restart:id-db-02"]; r.Priority != P3 ||
		!slices.Equal(r.Reasons, []string{"no open finding waits for it: replaced files are still loaded (P3)"}) {
		t.Errorf("restart db-02: %+v", r)
	}

	rb := as["host-reboot:id-db-01"]
	if rb.Priority != P1 || rb.Title != "Reboot · db-01" || rb.Effect != "activates installed fixes for 1 CVE" {
		t.Errorf("reboot db-01: %+v", rb)
	}
	if r := as["host-reboot:id-web-02"]; r.Priority != P3 || r.Title != "Reboot · web-02" || r.Effect != "kernel 6.1.0-57-amd64 installed, 6.1.0-56-amd64 running" {
		t.Errorf("reboot web-02: %+v", r)
	}

	mig := as["os-migration:debian:11"]
	if mig.Priority != P1 || mig.Title != "Migrate off Debian GNU/Linux 11 (bullseye) · old-01" || mig.Effect != "support has ended" ||
		!slices.Equal(mig.Reasons, []string{"Debian GNU/Linux 11 (bullseye): LTS ended on 2026-08-31 per endoflife.date",
			"distribution support has ended: no more security updates (P1)"}) {
		t.Errorf("migration: %+v", mig)
	}
	if m := as["os-migration:debian:12"]; m.Priority != P2 || m.Title != "Plan the migration off Debian GNU/Linux 12 (bookworm) · soon-01" || m.Effect != "support ends soon" {
		t.Errorf("ending: %+v", m)
	}

	// Unconfirmed findings and archived hosts make no action.
	for _, a := range got {
		for _, tg := range a.Targets {
			if slices.Contains(tg.Findings, 40) || tg.HostID == "id-gone-01" {
				t.Errorf("%s has unconfirmed or archived: %+v", a.Key, tg)
			}
		}
	}
}

// The key never holds the set of hosts: a new host keeps the action.
func TestKeyWithoutHosts(t *testing.T) {
	in := fleet()
	before := byKey(Build(in))["package-upgrade:Debian:bookworm:openssl"]
	in.Hosts["id-web-03"] = store.Host{ID: "id-web-03", Name: "web-03"}
	in.Findings = append(in.Findings, finding(60, "id-web-03", "openssl", "CVE-2099-0042", store.FindingFixAvailable, inUse))
	after := byKey(Build(in))["package-upgrade:Debian:bookworm:openssl"]
	if store.ActionID(before.Key) != store.ActionID(after.Key) || len(after.Targets) != 3 || after.InUse != 2 {
		t.Errorf("before %+v\nafter %+v", before, after)
	}
}

// The source → binary mapping (ARCHITECTURE §3): a package-upgrade names
// the installed binary packages of the source with their candidate, once
// across advisories, every architecture; for the kernel the meta package,
// not the running image, whose candidate is what is installed.
func TestBuildPackages(t *testing.T) {
	bin := func(name, arch, version, cand string) store.FindingBinary {
		return store.FindingBinary{Name: name, Arch: arch, Version: version, SourceVersion: version, Candidate: cand}
	}
	a := finding(1, "h", "openssl", "CVE-2099-0001", store.FindingFixAvailable, inUse)
	a.Binaries = []store.FindingBinary{bin("libssl3", "amd64", "3.0.22-1", "3.0.23-1"), bin("libssl3", "i386", "3.0.22-1", "3.0.23-1"),
		bin("openssl", "amd64", "3.0.22-1", "3.0.23-1")}
	b := finding(2, "h", "openssl", "CVE-2099-0002", store.FindingFixAvailable, inUse)
	b.Binaries = []store.FindingBinary{bin("libssl3", "amd64", "3.0.22-1", "3.0.23-1")}
	k := finding(3, "h", "linux", "CVE-2099-0003", store.FindingFixAvailable, store.Usage{InUse: store.UsageYes, By: []string{store.UsageRunningKernel}})
	k.Binaries = []store.FindingBinary{bin("linux-image-6.1.0-57-amd64", "amd64", "6.1.192-3", "6.1.192-3"),
		bin("linux-image-amd64", "amd64", "6.1.192-3", "6.1.199-1")}
	in := Input{Now: now, Hosts: map[string]store.Host{"h": {ID: "h", Name: "h1"}}, Data: testData(), Findings: []store.Finding{a, b, k}}
	as := byKey(Build(in))

	ssl := as["package-upgrade:Debian:bookworm:openssl"].Targets[0]
	wantSSL := []store.PackageUpgrade{{Name: "libssl3", Arch: "amd64", From: "3.0.22-1", To: "3.0.23-1"},
		{Name: "libssl3", Arch: "i386", From: "3.0.22-1", To: "3.0.23-1"}, {Name: "openssl", Arch: "amd64", From: "3.0.22-1", To: "3.0.23-1"}}
	if !slices.Equal(ssl.Packages, wantSSL) || !slices.Equal(ssl.Detail, []string{"libssl3 3.0.22-1 → 3.0.23-1", "openssl 3.0.22-1 → 3.0.23-1"}) {
		t.Errorf("openssl %+v", ssl)
	}
	lx := as["package-upgrade:Debian:bookworm:linux"]
	if !slices.Equal(lx.Targets[0].Packages, []store.PackageUpgrade{{Name: "linux-image-amd64", Arch: "amd64", From: "6.1.192-3", To: "6.1.199-1"}}) ||
		!slices.Equal(lx.Impact, []string{"reboot needed after the upgrade"}) {
		t.Errorf("linux %+v", lx)
	}
}

// A fix for a KEV vulnerability Debian rates unimportant stays an upgrade,
// at P1 instead of P0, and says both assessments (decided 2026-12-08);
// a restart of the fix installed elsewhere follows it.
func TestBuildKEVUnimportant(t *testing.T) {
	f := finding(1, "h", "openssh", "CVE-2099-0666", store.FindingFixAvailable, notInUse)
	f.Urgency = "unimportant"
	installed := finding(2, "h2", "openssh", "CVE-2099-0666", store.FindingFixAvailable, inUse)
	installed.Urgency, installed.Restart = "unimportant", []string{"ssh.service"}
	in := Input{Now: now, Hosts: map[string]store.Host{"h": {ID: "h", Name: "h1"}, "h2": {ID: "h2", Name: "h2"}},
		Data: testData(), Findings: []store.Finding{f, installed}}
	as := byKey(Build(in))
	up := as["package-upgrade:Debian:bookworm:openssh"]
	// "KEV: stays P1" decides nothing: evidence only (level 3).
	want := []string{
		"in CISA KEV since 2026-03-01, known ransomware use; " + KEVUnimportantBasis,
	}
	if up.Priority != P1 || !slices.Equal(up.Reasons, want) {
		t.Errorf("upgrade P%d %q\nwant %q", up.Priority, up.Reasons, want)
	}
	if rs := as["service-restart:h2"]; rs.Priority != P1 {
		t.Errorf("restart %+v", rs)
	}
}

// When the candidate fixes all, the title says so; with notes about
// missing exploitation data, the reasons say what the priority lacks.
func TestBuildClosesAllWithNotes(t *testing.T) {
	in := Input{Now: now, Hosts: map[string]store.Host{"h": {ID: "h", Name: "h1"}},
		Findings: []store.Finding{
			finding(1, "h", "curl", "CVE-2099-0002", store.FindingFixAvailable, inUse),
			finding(2, "h", "curl", "CVE-2099-0001", store.FindingFixAvailable, inUse),
		},
		Notes: []string{"no CISA KEV data yet: priority without it"},
	}
	as := Build(in)
	if len(as) != 1 || as[0].Title != "Upgrade curl · h1" || as[0].Effect != "closes 2 CVEs" || as[0].Priority != P2 ||
		as[0].Reasons[len(as[0].Reasons)-1] != "no CISA KEV data yet: priority without it" {
		t.Errorf("%+v", as)
	}
}

func TestFeedNotes(t *testing.T) {
	stale := map[string]time.Duration{kevFeed: 48 * time.Hour, epssFeed: 72 * time.Hour}
	feeds := map[string]store.FeedState{kevFeed: {Gen: 3, LastSuccess: now.Add(-49 * time.Hour)}}
	got := feedNotes(feeds, stale, now)
	want := []string{"CISA KEV data is stale (last checked 2026-12-05 11:00:00 UTC)", "no EPSS data yet: priority without it"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	feeds[epssFeed] = store.FeedState{Gen: 1, LastSuccess: now}
	feeds[kevFeed] = store.FeedState{Gen: 4, LastSuccess: now}
	if got := feedNotes(feeds, stale, now); got != nil {
		t.Errorf("fresh: %q", got)
	}
}

// apt-sources: one action per host and cause, with the highest priority of
// the host's fix_published findings (ADR 0010, decided 2026-12-08).
func TestAptSources(t *testing.T) {
	refresh := store.AptIssue{Variant: store.AptRefresh, Reason: "apt lists 9 days old"}
	security := store.AptIssue{Variant: store.AptAddSecurity, Suite: "bookworm-security",
		Reason: "security repository not configured (no package list for bookworm-security)"}
	published := func(id int64, src, adv string, usage store.Usage) store.Finding {
		f := finding(id, "id-web-01", src, adv, store.FindingFixPublished, usage)
		f.Reasons = []string{security.Reason, refresh.Reason}
		return f
	}
	kevMinor := published(8, "openssh", "CVE-2099-0666", notInUse)
	kevMinor.Urgency = "unimportant"
	unconfirmed := published(4, "curl", "CVE-2021-4034", inUse)
	unconfirmed.Unconfirmed = "Debian has not determined yet whether curl in bookworm is affected"

	tests := []struct {
		name     string
		issues   []store.AptIssue
		findings []store.Finding
		want     map[string]int // key -> priority
	}{
		{"KEV fix not installable: P0, both causes", []store.AptIssue{security, refresh}, []store.Finding{
			published(1, "policykit-1", "CVE-2021-4034", privileged),
			published(2, "openssl", "CVE-2099-0002", notInUse),
		}, map[string]int{"apt-sources:add-security:id-web-01": P0, "apt-sources:refresh:id-web-01": P0}},
		{"KEV, Debian unimportant: P1, also when the fix is not installable", []store.AptIssue{security}, []store.Finding{
			kevMinor, published(9, "openssl", "CVE-2099-0002", inUse),
		}, map[string]int{"apt-sources:add-security:id-web-01": P1}},
		{"high EPSS, not in use: routine, lowered to P3 (ADR 0015)", []store.AptIssue{refresh}, []store.Finding{
			published(3, "openssl", "CVE-2099-0042", notInUse),
		}, map[string]int{"apt-sources:refresh:id-web-01": P3}},
		{"no fix_published finding: nothing missing", []store.AptIssue{refresh, security}, []store.Finding{
			finding(5, "id-web-01", "openssl", "CVE-2099-0042", store.FindingFixAvailable, inUse),
			finding(6, "id-web-01", "openssl", "TEMP-0000000-1A2B3C", store.FindingAffected, inUse),
		}, map[string]int{"package-upgrade:Debian:bookworm:openssl": P1}},
		{"unconfirmed makes none", []store.AptIssue{security}, []store.Finding{unconfirmed}, map[string]int{}},
		{"no cause known: none (the upgrade says why)", nil, []store.Finding{
			published(7, "openssl", "CVE-2099-0042", inUse),
		}, map[string]int{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := Input{Now: now, Data: testData(),
				Hosts:    map[string]store.Host{"id-web-01": {ID: "id-web-01", Name: "web-01"}},
				States:   map[string]store.MatchState{"id-web-01": {HostID: "id-web-01", Pending: store.HostPending{AptSources: tc.issues}}},
				Findings: tc.findings,
			}
			got := map[string]int{}
			for _, a := range Build(in) {
				got[a.Key] = a.Priority
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for k, p := range tc.want {
				if g, ok := got[k]; !ok || g != p {
					t.Errorf("%s: got P%d (%v), want P%d", k, g, ok, p)
				}
			}
		})
	}

	in := Input{Now: now, Data: testData(), Notes: []string{"no EPSS data yet: priority without it"},
		Hosts:  map[string]store.Host{"id-web-01": {ID: "id-web-01", Name: "web-01"}},
		States: map[string]store.MatchState{"id-web-01": {HostID: "id-web-01", Pending: store.HostPending{AptSources: []store.AptIssue{security, refresh}}}},
		Findings: []store.Finding{
			published(1, "policykit-1", "CVE-2021-4034", privileged),
			published(2, "openssl", "CVE-2099-0002", notInUse),
			published(3, "openssl", "CVE-2099-0042", inUse),
		},
	}
	as := byKey(Build(in))
	sec := as["apt-sources:add-security:id-web-01"]
	if sec.Kind != store.ActionAptSources || sec.Variant != store.AptAddSecurity || sec.InUse != 1 ||
		sec.Title != "Add security repository bookworm-security · web-01" || sec.Effect != "3 fixes waiting" {
		t.Errorf("add-security: %+v", sec)
	}
	wantReasons := []string{
		security.Reason,
		"in CISA KEV since 2022-06-27",
		"no EPSS data yet: priority without it",
	}
	if !slices.Equal(sec.Reasons, wantReasons) {
		t.Errorf("reasons\n%q\nwant\n%q", sec.Reasons, wantReasons)
	}

	// KEV that Debian rates unimportant: P1, both assessments named.
	minorIn := in
	minorIn.Findings = []store.Finding{kevMinor, published(3, "openssl", "CVE-2099-0002", notInUse)}
	minor := byKey(Build(minorIn))["apt-sources:add-security:id-web-01"]
	wantMinor := []string{
		security.Reason,
		"in CISA KEV since 2026-03-01, known ransomware use; " + KEVUnimportantBasis,
		"no EPSS data yet: priority without it",
	}
	if minor.Priority != P1 || !slices.Equal(minor.Reasons, wantMinor) {
		t.Errorf("KEV unimportant: P%d\n%q\nwant\n%q", minor.Priority, minor.Reasons, wantMinor)
	}
	if tg := sec.Targets[0]; tg.Priority != P0 || !slices.Equal(tg.Findings, []int64{1, 2, 3}) || !slices.Equal(tg.Detail, []string{
		security.Reason, "fixes waiting: openssl (2 CVEs), policykit-1 (1 CVE)",
	}) {
		t.Errorf("target %+v", tg)
	}
	if r := as["apt-sources:refresh:id-web-01"]; r.Variant != store.AptRefresh ||
		r.Title != "Refresh package lists · web-01" || r.Effect != "3 fixes waiting" {
		t.Errorf("refresh: %+v", r)
	}
}

// Levels 0 and 1 name no single advisory (ADR 0014): reasons count the
// advisories with the same basis, the most first, and those not closed
// per cause.
func TestReasonsCountAdvisories(t *testing.T) {
	kev := []string{"in CISA KEV since 2026-10-26"}
	r := func(id string, basis []string, use string, weight float64) rated {
		return rated{f: store.Finding{Advisory: id}, p: P0, basis: basis, use: use, shown: use, weight: weight}
	}
	var acc reasonAcc
	for _, x := range []rated{
		r("CVE-1", kev, "used by nginx.service", 2), r("CVE-1", kev, "", 2), r("CVE-1", kev, "", 2), // 3 hosts
		r("CVE-2", kev, "", 2),
		r("CVE-3", []string{"EPSS 0.30"}, "", 0.3),
		r("TEMP-4", []string{"EPSS 0.40"}, "", 0.4),
		r("CVE-5", []string{"EPSS 0.92"}, "", 0.92),
		r("CVE-6", []string{"EPSS 0.50"}, "", 0.5),
	} {
		acc.add(x)
	}
	got := acc.reasons(P0, 3)
	want := []string{
		"2 CVEs: in CISA KEV since 2026-10-26 (1 to 3 of 3 hosts)",
		"used by nginx.service",
		"EPSS 0.92 (1 of 3 hosts)",
		"EPSS 0.50 (1 of 3 hosts)",
		"and 2 more advisories at P0",
	}
	if !slices.Equal(got, want) {
		t.Errorf("reasons\n%q\nwant\n%q", got, want)
	}

	nc := notClosedReasons(map[string]string{"CVE-7": "no fix in Debian yet", "CVE-8": "no fix in Debian yet",
		"CVE-9": "fix not installable: a", "TEMP-1": "fix not installable: b", "CVE-10": "fix not installable: c"})
	wantNC := []string{
		"2 CVEs: no fix in Debian yet",
		"1 CVE: fix not installable: a",
		"1 advisory: fix not installable: b",
		"1 more CVE for other reasons",
	}
	if !slices.Equal(nc, wantNC) {
		t.Errorf("not closed\n%q\nwant\n%q", nc, wantNC)
	}
	for _, line := range append(got, nc...) {
		if strings.Contains(line, "CVE-") || strings.Contains(line, "TEMP-") {
			t.Errorf("an advisory ID at level 1: %q", line)
		}
	}
}

// A live patch changes nothing about an Ubuntu kernel finding in KEV
// (decided 2026-12-19): it stays an alert, the upgrade and host-reboot
// stay, and the reboot names the live patch.
func TestBuildLivepatch(t *testing.T) {
	build := func(livepatch bool) map[string]store.Action {
		in := fleet()
		f := finding(60, "id-db-02", "linux-hwe-6.17", "CVE-2021-4034", store.FindingFixAvailable,
			store.Usage{InUse: store.UsageYes, By: []string{store.UsageRunningKernel}})
		f.Ecosystem, f.Urgency = "Ubuntu:24.04", "high"
		f.Reboot, f.Reasons = true, []string{"fixed kernel 6.17.0-42-generic (6.17.0-42.42~24.04.1) installed, not running: reboot needed"}
		st := in.States["id-db-02"]
		if livepatch {
			f.Reasons = append(f.Reasons, "Livepatch active, coverage not checked (lkp_Ubuntu_6_17_0_40_40_generic_7)")
			st.Kernel.Livepatches = []string{"lkp_Ubuntu_6_17_0_40_40_generic_7"}
		}
		in.States["id-db-02"] = st
		in.Findings = append(in.Findings, f)
		return byKey(Build(in))
	}
	without, with := build(false), build(true)
	rb, ok := with["host-reboot:id-db-02"]
	if !ok {
		t.Fatalf("no host-reboot with a live patch: %v", slices.Collect(maps.Keys(with)))
	}
	if rb.Priority != without["host-reboot:id-db-02"].Priority || rb.Priority != P0 {
		t.Errorf("reboot priority %d, without the live patch %d", rb.Priority, without["host-reboot:id-db-02"].Priority)
	}
	if !slices.Contains(rb.Targets[0].Detail, "Livepatch active, coverage not checked (lkp_Ubuntu_6_17_0_40_40_generic_7)") {
		t.Errorf("reboot detail: %+v", rb.Targets[0].Detail)
	}
	if slices.ContainsFunc(without["host-reboot:id-db-02"].Targets[0].Detail, func(d string) bool { return strings.HasPrefix(d, "Livepatch") }) {
		t.Errorf("note without a live patch: %+v", without["host-reboot:id-db-02"].Targets[0].Detail)
	}
}

// The restart gap (ADR 0010): a restart whose target loaded a version
// that is not known has an unknown security relevance. It is P2, never
// lowered to P3, and says why; a finding waiting with a higher priority
// keeps its own.
func TestBuildRestartRelevanceUnknown(t *testing.T) {
	in := fleet()
	why := store.UnknownLoaded{Package: "libc6:amd64", Reason: "no upgrade of libc6 since sshd (pid 600) started (2026-06-01 08:00 UTC) in /var/log/dpkg.log"}
	st := in.States["id-db-02"]
	st.Pending.Restarts = []store.PendingRestart{
		{Target: "cron.service", Packages: []string{"libcap2:amd64"}},
		{Target: "ssh.service", Packages: []string{"libc6:amd64"}, Unknown: []store.UnknownLoaded{why}},
	}
	in.States["id-db-02"] = st
	r := byKey(Build(in))["service-restart:id-db-02"]
	wantReasons := []string{"restart needed, security relevance unknown: version loaded not known for libc6:amd64 (" + why.Reason + "); not lowered to P3"}
	wantDetail := []string{"cron.service: replaced files of libcap2:amd64 (no open finding)",
		"ssh.service: replaced files of libc6:amd64 (security relevance unknown)"}
	if r.Priority != P2 || r.Targets[0].Priority != P2 || !slices.Equal(r.Reasons, wantReasons) || !slices.Equal(r.Targets[0].Detail, wantDetail) {
		t.Errorf("restart db-02: %+v", r)
	}

	// web-01: a P2 finding waits as well; its reasons stay.
	st = in.States["id-web-01"]
	st.Pending.Restarts[0].Unknown = []store.UnknownLoaded{{Package: "libfoo1:amd64", Reason: "no /var/log/dpkg.log"}}
	in.States["id-web-01"] = st
	r = byKey(Build(in))["service-restart:id-web-01"]
	if r.Priority != P2 || len(r.Reasons) == 0 || strings.HasPrefix(r.Reasons[0], "restart needed") ||
		!slices.Contains(r.Targets[0].Detail, "bash (pid 900): replaced files of libfoo1:amd64 (security relevance unknown)") {
		t.Errorf("restart web-01: %+v", r)
	}
}
