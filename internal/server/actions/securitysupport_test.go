package actions

import (
	"slices"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Ended support: its own section with the open advisories, off the
// watchlist, still on the KEV list with the reason; ending within 90 days:
// a line; later or limited: neither (level 3 only).
func TestSummariseSupport(t *testing.T) {
	hosts := map[string]store.Host{}
	for _, n := range []string{"web-01", "web-02", "db-01"} {
		hosts["id-"+n] = store.Host{ID: "id-" + n, Name: n}
	}
	mupdf := store.SupportLimit{Source: "mupdf", Status: store.SupportLimitEnded, Ends: "2026-03-01", LastVersion: "1.21.1+ds2-1",
		Details: "Too many issues"}
	wolfssl := store.SupportLimit{Source: "wolfssl", Status: store.SupportLimitEnded, Details: "Unsuitable"}
	nodejs := store.SupportLimit{Source: "nodejs", Status: store.SupportLimitEnding, Ends: "2027-01-31", Details: "EOL upstream"}
	later := store.SupportLimit{Source: "golang-1.19", Status: store.SupportLimitEnding, Ends: "2027-06-30"}
	limited := store.SupportLimit{Source: "golang-1.21", Status: store.SupportLimitLimited}
	state := func(l ...store.SupportLimit) store.MatchState {
		return store.MatchState{Ecosystem: bookworm, Pending: store.HostPending{SecuritySupport: l}}
	}
	kev := finding(1, "id-web-01", "mupdf", "CVE-2099-0666", store.FindingAffected, inUse)
	unconfirmed := finding(4, "id-web-01", "mupdf", "CVE-2099-0004", store.FindingAffected, inUse)
	unconfirmed.Unconfirmed = "tracker status undetermined"
	in := Input{
		Now: now, Hosts: hosts, Data: testData(),
		States: map[string]store.MatchState{
			"id-web-01": state(mupdf, nodejs, later, limited),
			"id-web-02": state(mupdf, wolfssl),
			"id-db-01":  state(),
			"id-gone-1": state(wolfssl), // archived
		},
		Findings: []store.Finding{
			kev,
			finding(2, "id-web-02", "mupdf", "CVE-2099-0002", store.FindingAffected, inUse),
			finding(3, "id-web-02", "mupdf", "CVE-2099-0003", store.FindingFixPublished, inUse),
			unconfirmed,
			// Not ended on db-01: on the watchlist.
			finding(5, "id-db-01", "mupdf", "CVE-2099-0005", store.FindingAffected, inUse),
			finding(6, "id-web-01", "nodejs", "CVE-2099-0006", store.FindingAffected, inUse),
		},
	}
	o := Summarise(in, Causes{Fix: testCause, Unconfirmed: testCause})
	wantEnded := []SupportItem{
		{Ecosystem: bookworm, Source: "mupdf", Ends: "2026-03-01", LastVersion: "1.21.1+ds2-1", Details: "Too many issues",
			Hosts: []string{"web-01", "web-02"}, Advisories: []string{"CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0666"}, KEV: 1},
		{Ecosystem: bookworm, Source: "wolfssl", Details: "Unsuitable", Hosts: []string{"web-02"}},
	}
	if !slices.EqualFunc(o.SupportEnded, wantEnded, equalItem) {
		t.Errorf("ended:\n got %+v\nwant %+v", o.SupportEnded, wantEnded)
	}
	wantEnding := []SupportItem{{Ecosystem: bookworm, Source: "nodejs", Ends: "2027-01-31", Details: "EOL upstream",
		Hosts: []string{"web-01"}, Advisories: []string{"CVE-2099-0006"}}}
	if !slices.EqualFunc(o.SupportEnding, wantEnding, equalItem) {
		t.Errorf("ending:\n got %+v\nwant %+v", o.SupportEnding, wantEnding)
	}
	var watch []string
	for _, w := range o.Watchlist {
		watch = append(watch, w.Source+":"+w.Hosts[0])
	}
	if want := []string{"mupdf:db-01", "nodejs:web-01"}; !slices.Equal(watch, want) {
		t.Errorf("watchlist %v, want %v", watch, want)
	}
	if len(o.KEV) != 1 || !slices.Equal(o.KEV[0].Why, []string{"no fix in Debian: its security support for mupdf ended"}) {
		t.Errorf("KEV: %+v", o.KEV)
	}
}

func equalItem(a, b SupportItem) bool {
	return a.Ecosystem == b.Ecosystem && a.Source == b.Source && a.Ends == b.Ends && a.LastVersion == b.LastVersion &&
		a.Details == b.Details && slices.Equal(a.Hosts, b.Hosts) && slices.Equal(a.Advisories, b.Advisories) && a.KEV == b.KEV
}

func TestSupportNote(t *testing.T) {
	for _, tc := range []struct {
		l    store.SupportLimit
		want string
	}{
		{store.SupportLimit{Source: "mupdf", Status: store.SupportLimitEnded, Ends: "2026-03-01", Details: "Too many issues"},
			"Debian security support for mupdf ended on 2026-03-01: no further security fixes (debian-security-support: Too many issues)"},
		{store.SupportLimit{Source: "wolfssl", Status: store.SupportLimitEnded},
			"Debian security support for wolfssl ended (date not stated): no further security fixes"},
		{store.SupportLimit{Source: "nodejs", Status: store.SupportLimitEnding, Ends: "2027-01-31"},
			"Debian security support for nodejs ends on 2027-01-31"},
		{store.SupportLimit{Source: "golang-1.19", Status: store.SupportLimitLimited, Details: "See README.Debian.security"},
			"Debian security support for golang-1.19 is limited (debian-security-support: See README.Debian.security)"},
	} {
		if got := SupportNote(tc.l); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
}
