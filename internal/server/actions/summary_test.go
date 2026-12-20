package actions

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// testCause stands in for match.FixCause: the reason up to its colon.
func testCause(r string) string {
	c, _, _ := strings.Cut(r, ":")
	return c
}

func TestSummarise(t *testing.T) {
	hosts := map[string]store.Host{}
	for _, n := range []string{"web-01", "web-02", "db-01"} {
		hosts["id-"+n] = store.Host{ID: "id-" + n, Name: n}
	}
	published := func(id int64, host, src, adv, reason string) store.Finding {
		f := finding(id, host, src, adv, store.FindingFixPublished, notInUse)
		f.Reasons = []string{reason}
		return f
	}
	kernelUse := store.Usage{InUse: store.UsageYes, By: []string{store.UsageRunningKernel}}
	kernel := func(id int64, host, adv, urgency, installed string) store.Finding {
		f := finding(id, host, "linux", adv, store.FindingAffected, kernelUse)
		f.Urgency, f.Installed, f.FixedVersion = urgency, installed, ""
		return f
	}
	unimportant := finding(13, "id-web-01", "openssl", "CVE-2099-0003", store.FindingAffected, inUse)
	unimportant.Urgency = "unimportant"
	unconfirmed := finding(40, "id-db-01", "openssl", "CVE-2099-0004", store.FindingAffected, inUse)
	unconfirmed.Unconfirmed = "tracker status undetermined"
	container := finding(41, "id-db-01", "openssl", "CVE-2099-0005", store.FindingAffected, inUse)
	container.Scope = 7
	container.Unconfirmed = "tracker status undetermined"
	unconfirmedKernel := kernel(34, "id-web-01", "CVE-2021-4034", "high", "6.1.158-1")
	unconfirmedKernel.Unconfirmed = "the running kernel 6.15.0-custom: compared with linux-image-6.1.0-57-amd64"
	archivedUnconfirmed := finding(52, "id-gone-01", "openssl", "CVE-2099-0004", store.FindingAffected, inUse)
	archivedUnconfirmed.Unconfirmed = "tracker status undetermined"
	// In KEV, but Debian rates it unimportant (CVE-2026-123158 in OpenSSH):
	// without a fix unconfirmed; with a published fix that is not
	// installable counted as such, but not on the KEV list either.
	kevMinor := finding(60, "id-web-02", "openssh", "CVE-2099-0667", store.FindingAffected, inUse)
	kevMinor.Urgency = "unimportant"
	kevMinorFixed := finding(61, "id-db-01", "openssh", "CVE-2099-0667", store.FindingFixPublished, inUse)
	kevMinorFixed.Urgency, kevMinorFixed.Reasons = "unimportant*", []string{"package lists unknown (aptsources failed)"}
	data := testData()
	data.KEV["CVE-2099-0667"] = store.KEVEntry{CVE: "CVE-2099-0667", DateAdded: "2026-11-09"}

	in := Input{
		Now: now, Hosts: hosts, Data: data,
		Findings: []store.Finding{
			// KEV without a fix in Debian, on two hosts.
			finding(10, "id-web-01", "openssl", "CVE-2099-0666", store.FindingAffected, inUse),
			finding(11, "id-web-02", "openssl", "CVE-2099-0666", store.FindingAffected, notInUse),
			unimportant,
			// KEV whose fix is published: web-02 has an apt-sources action
			// (not listed), db-01 has no host-wide cause (listed, counted).
			published(20, "id-web-02", "policykit-1", "CVE-2021-4034", "security repository not configured (no source for bookworm-security)"),
			published(21, "id-db-01", "policykit-1", "CVE-2021-4034", "package lists unknown (aptsources failed)"),
			published(22, "id-db-01", "curl", "CVE-2099-0001", "package lists unknown (aptsources failed)"),
			published(23, "id-web-01", "libxml2", "CVE-2099-0002", "not in the configured package sources: libxml2"),
			// Unfixed kernel CVEs: one line per host and kernel.
			kernel(30, "id-web-01", "CVE-2099-1001", "medium", "6.1.158-1"),
			kernel(31, "id-web-01", "CVE-2099-1002", "unimportant", "6.1.158-1"),
			kernel(32, "id-web-01", "CVE-2099-1003", "low", "6.1.158-1"),
			kernel(33, "id-db-01", "CVE-2099-1001", "medium", "6.1.153-1"),
			unconfirmed, container, unconfirmedKernel, archivedUnconfirmed, kevMinor, kevMinorFixed,
			finding(50, "id-gone-01", "openssl", "CVE-2099-0666", store.FindingAffected, inUse), // archived
			finding(51, "id-web-01", "zlib", "CVE-2099-0009", store.FindingFixAvailable, inUse), // an action
		},
		States: map[string]store.MatchState{
			"id-web-02": {HostID: "id-web-02", Pending: store.HostPending{AptSources: []store.AptIssue{
				{Variant: store.AptAddSecurity, Suite: "bookworm-security", Reason: "security repository not configured (no source for bookworm-security)"}}}},
		},
	}
	o := Summarise(in, Causes{Fix: testCause, Unconfirmed: testCause})

	wantKEV := []KEVOpen{
		{Entry: data.KEV["CVE-2099-0666"], Hosts: []string{"web-01", "web-02"}, Sources: []string{"openssl (Debian bookworm)"},
			Why: []string{"no fix in Debian yet (Debian urgency: medium)"}},
		{Entry: data.KEV["CVE-2021-4034"], Hosts: []string{"db-01"}, Sources: []string{"policykit-1 (Debian bookworm)"},
			Why: []string{"fix not installable: package lists unknown (aptsources failed)"}},
	}
	if !reflect.DeepEqual(o.KEV, wantKEV) {
		t.Errorf("KEV\n got %+v\nwant %+v", o.KEV, wantKEV)
	}

	wantNI := NotInstallable{Findings: 4, Hosts: 2, Causes: []CauseCount{
		{Cause: "package lists unknown (aptsources failed)", Findings: 3, Hosts: 1},
		{Cause: "not in the configured package sources", Findings: 1, Hosts: 1},
	}}
	if !reflect.DeepEqual(o.NotInstallable, wantNI) {
		t.Errorf("not installable\n got %+v\nwant %+v", o.NotInstallable, wantNI)
	}

	wantWatch := []NoFixItem{
		{Ecosystem: bookworm, Source: "openssl", Hosts: []string{"web-01", "web-02"},
			Advisories: []string{"CVE-2099-0003", "CVE-2099-0666"}, KEV: 1, Unimportant: 1},
		{Ecosystem: bookworm, Source: "linux", Kernel: true, Host: "web-01", Installed: "6.1.158-1", Hosts: []string{"web-01"},
			Advisories: []string{"CVE-2099-1001", "CVE-2099-1002", "CVE-2099-1003"}, Unimportant: 1},
		{Ecosystem: bookworm, Source: "linux", Kernel: true, Host: "db-01", Installed: "6.1.153-1", Hosts: []string{"db-01"},
			Advisories: []string{"CVE-2099-1001"}},
	}
	if !reflect.DeepEqual(o.NoFix, wantWatch) {
		t.Errorf("watchlist\n got %+v\nwant %+v", o.NoFix, wantWatch)
	}

	// Unconfirmed: counted and grouped for review, KEV first; never in
	// the KEV list, the counts or the watchlist above.
	wantU := Unconfirmed{Findings: 3, Hosts: 3, KEV: 2,
		Causes: []CauseCount{{Cause: KEVUnimportant, Findings: 1, Hosts: 1},
			{Cause: "the running kernel 6.15.0-custom", Findings: 1, Hosts: 1},
			{Cause: "tracker status undetermined", Findings: 1, Hosts: 1}},
		Items: []UnconfirmedItem{
			{Ecosystem: bookworm, Source: "linux", Cause: "the running kernel 6.15.0-custom", Kernel: true, Host: "web-01",
				Hosts: []string{"web-01"}, Advisories: []string{"CVE-2021-4034"}, KEV: 1, Reasons: []string{unconfirmedKernel.Unconfirmed}},
			{Ecosystem: bookworm, Source: "openssh", Cause: KEVUnimportant, Hosts: []string{"web-02"},
				Advisories: []string{"CVE-2099-0667"}, KEV: 1, Reasons: []string{KEVUnimportant},
				Links: []string{"https://security-tracker.debian.org/tracker/CVE-2099-0667"}},
			{Ecosystem: bookworm, Source: "openssl", Cause: "tracker status undetermined", Hosts: []string{"db-01"},
				Advisories: []string{"CVE-2099-0004"}, Reasons: []string{"tracker status undetermined"}},
		}}
	if !reflect.DeepEqual(o.Unconfirmed, wantU) {
		t.Errorf("unconfirmed\n got %+v\nwant %+v", o.Unconfirmed, wantU)
	}
}

func TestSummariseEmpty(t *testing.T) {
	o := Summarise(Input{Now: now}, Causes{Fix: testCause, Unconfirmed: testCause})
	if o.KEV != nil || o.NoFix != nil || o.NotInstallable.Findings != 0 || o.NotInstallable.Causes != nil ||
		o.Unconfirmed.Findings != 0 || o.Unconfirmed.Items != nil {
		t.Errorf("%+v", o)
	}
}

func TestUnconfirmedReason(t *testing.T) {
	d := testData()
	for _, tc := range []struct {
		name    string
		adv     string
		state   string
		urgency string
		matcher string
		want    string
	}{
		{"KEV, unimportant, no fix", "CVE-2099-0666", store.FindingAffected, "unimportant", "", KEVUnimportant},
		{"KEV, unimportant* (not final), no fix", "CVE-2099-0666", store.FindingAffected, "unimportant*", "", KEVUnimportant},
		{"KEV, unimportant, fix available: a P1 upgrade", "CVE-2099-0666", store.FindingFixAvailable, "unimportant", "", ""},
		{"KEV, unimportant, fix published", "CVE-2099-0666", store.FindingFixPublished, "unimportant", "", ""},
		{"KEV, high, no fix", "CVE-2099-0666", store.FindingAffected, "high", "", ""},
		{"not in KEV, unimportant, no fix: watchlist", "CVE-2099-0002", store.FindingAffected, "unimportant", "", ""},
		{"the matcher's reason first", "CVE-2099-0666", store.FindingAffected, "unimportant", "tracker status undetermined",
			"tracker status undetermined"},
	} {
		f := finding(1, "id-web-01", "openssh", tc.adv, tc.state, inUse)
		f.Urgency, f.Unconfirmed = tc.urgency, tc.matcher
		if got := unconfirmedReason(f, d); got != tc.want {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
}

func TestTrackerLink(t *testing.T) {
	if got := TrackerLink(bookworm, "CVE-2026-123158"); got != "https://security-tracker.debian.org/tracker/CVE-2026-123158" {
		t.Error(got)
	}
	if got := TrackerLink("Ubuntu:24.04", "CVE-2026-123158"); got != "https://ubuntu.com/security/CVE-2026-123158" {
		t.Error(got)
	}
	if got := TrackerLink("Fedora:43", "CVE-2026-123158"); got != "" {
		t.Error(got)
	}
}

func TestUrgencyNote(t *testing.T) {
	for _, tc := range []struct{ ecosystem, in, want string }{
		{"Debian:bookworm", "", ""},
		{"Debian:bookworm", "not yet assigned", ""},
		{"Debian:bookworm", "high", " (Debian urgency: high)"},
		{"Ubuntu:24.04", "", ""},
		{"Ubuntu:24.04", "high", " (Ubuntu priority: high)"},
	} {
		if got := urgencyNote(tc.ecosystem, tc.in); got != tc.want {
			t.Errorf("%s %q: %q", tc.ecosystem, tc.in, got)
		}
	}
}

// A CVE in CISA KEV without data for the running kernel's variant (an
// unconfirmed Ubuntu kernel finding) is to check and also among the known
// exploited vulnerabilities no action fixes (maintainer, 2026-12-20); one
// not in KEV is only unconfirmed, and makes no action.
func TestSummariseKEVWithoutVariant(t *testing.T) {
	in := fleet()
	reason := "no data for kernel variant linux-gke in 24.04: Canonical lists this CVE for other kernel variants only"
	kernel := store.Usage{InUse: store.UsageYes, By: []string{store.UsageRunningKernel}}
	kev := finding(70, "id-db-02", "linux-gke", "CVE-2099-0666", store.FindingAffected, kernel)
	notKEV := finding(71, "id-db-02", "linux-gke", "CVE-2099-0777", store.FindingAffected, kernel)
	for _, f := range []*store.Finding{&kev, &notKEV} {
		f.Ecosystem, f.Unconfirmed, f.FixedVersion = "Ubuntu:24.04", reason, ""
	}
	in.Findings = []store.Finding{kev, notKEV}
	o := Summarise(in, Causes{Fix: match.FixCause, Unconfirmed: match.UnconfirmedCause})
	if len(o.KEV) != 1 || o.KEV[0].Entry.CVE != "CVE-2099-0666" || !slices.Equal(o.KEV[0].Hosts, []string{"db-02"}) ||
		!slices.Equal(o.KEV[0].Why, []string{"to check: " + reason}) || !slices.Equal(o.KEV[0].Sources, []string{"linux-gke (Ubuntu 24.04)"}) {
		t.Errorf("KEV: %+v", o.KEV)
	}
	if o.Unconfirmed.Findings != 2 || o.Unconfirmed.KEV != 1 || len(o.Unconfirmed.Causes) != 1 || o.Unconfirmed.Causes[0].Cause != match.UnconfirmedNoVariantData {
		t.Errorf("unconfirmed: %+v", o.Unconfirmed)
	}
	for _, a := range Build(in) {
		for _, tg := range a.Targets {
			if slices.Contains(tg.Findings, 70) || slices.Contains(tg.Findings, 71) {
				t.Errorf("an action for unconfirmed findings: %+v", a)
			}
		}
	}
}
