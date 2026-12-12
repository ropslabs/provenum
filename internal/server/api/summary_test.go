package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

func TestSummary(t *testing.T) {
	f := setup(t)
	var empty SummaryResponse
	if code := f.get(t, "/api/v1/summary", &empty); code != http.StatusOK ||
		empty.Sentence != "0 hosts: no open actions; feed data current." || empty.KEV.Packages == nil || empty.Gaps == nil {
		t.Fatalf("empty: %d %+v", code, empty)
	}
	f.seed(t)

	var s SummaryResponse
	if code := f.get(t, "/api/v1/summary", &s); code != http.StatusOK {
		t.Fatalf("summary: %d", code)
	}
	want := "4 hosts: 3 open actions (2 P0, 1 P1) on 3 hosts; 2 known exploited vulnerabilities without a fix to install; " +
		"2 published fixes not installable; 8 findings unconfirmed (1 in CISA KEV), to review; 4 hosts with coverage gaps; feed data current."
	if s.Sentence != want {
		t.Errorf("sentence\n got %q\nwant %q", s.Sentence, want)
	}
	if s.Hosts != 4 || s.Actions != (SummaryActions{Open: 3, P0: 2, P1: 1, Hosts: 3}) {
		t.Errorf("counts %d %+v", s.Hosts, s.Actions)
	}

	// libxml2: no fix in Debian, on every host; polkit: published, but
	// app-01's package lists are unknown and no action covers it (db-01's
	// is covered by its apt-sources action). Counts per package: no CVE
	// at level 0 (ADR 0014).
	wantKEV := KEVWithoutFixInfo{Advisories: 2, Hosts: 4, Ransomware: 1, Packages: []KEVPackage{
		{Package: "libxml2 (Debian bookworm)", Advisories: 1, Ransomware: 1, Hosts: []string{"app-01", "db-01", "web-01", "web-02"},
			Why: []string{"no fix in Debian yet (Debian urgency: high)"}},
		{Package: "policykit-1 (Debian bookworm)", Advisories: 1, Hosts: []string{"app-01"}, Why: []string{"fix not installable: " + match.AptUnknown}},
	}}
	if !reflect.DeepEqual(s.KEV, wantKEV) {
		t.Errorf("KEV\n got %+v\nwant %+v", s.KEV, wantKEV)
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "CVE-") {
		t.Errorf("an advisory ID in the summary: %s", raw)
	}

	wantNI := NotInstallableInfo{Findings: 2, Hosts: 1, Causes: []CauseInfo{{Cause: match.CauseListsUnknown, Findings: 2, Hosts: 1}}}
	if !reflect.DeepEqual(s.NotInstallable, wantNI) {
		t.Errorf("not installable %+v", s.NotInstallable)
	}

	// aptsources failed is a coverage gap of the host, not only a count; in
	// short and plain words at level 0.
	if len(s.Gaps) != 4 || s.Gaps[0].Host != "app-01" ||
		!slices.Contains(s.Gaps[0].Gaps, "Package sources could not be read, collector needs root") ||
		!slices.Contains(s.Gaps[0].Gaps, "Package sources unknown: fixes not checked against them") {
		t.Errorf("gaps %+v", s.Gaps)
	}
	// The host detail has each gap with its technical detail.
	var h HostInfo
	if code := f.get(t, "/api/v1/hosts/app-01", &h); code != http.StatusOK ||
		!slices.Contains(h.Gaps, store.Gap{Short: "Package sources could not be read, collector needs root",
			Detail: "collector aptsources failed: open /var/lib/apt/lists: permission denied"}) ||
		!slices.Contains(h.Gaps, store.Gap{Short: "Package sources unknown: fixes not checked against them",
			Detail: match.AptUnknown + ": fixes are not checked against the host's package sources"}) {
		t.Errorf("host gaps: %d %+v", code, h.Gaps)
	}
	if len(s.Feeds) != 1 || s.Feeds[0].State != feeds.StateOK || s.Feeds[0].LastError != "" {
		t.Errorf("feeds %+v", s.Feeds)
	}
	if s.Watchlist != (WatchlistCounts{Lines: 1, Advisories: 2, Hosts: 4, KEV: 1}) {
		t.Errorf("watchlist %+v", s.Watchlist)
	}
	// LibxmlKEVMinor (in KEV, Debian: unimportant, no fix) is unconfirmed,
	// not on the KEV list, nor on the watchlist (decided 2026-12-08).
	wantU := UnconfirmedCounts{Findings: 8, Hosts: 4, KEV: 1, Causes: []CauseInfo{
		{Cause: match.UnconfirmedUndetermined, Findings: 4, Hosts: 4}, {Cause: actions.KEVUnimportant, Findings: 4, Hosts: 4}}}
	if !reflect.DeepEqual(s.Unconfirmed, wantU) {
		t.Errorf("unconfirmed %+v", s.Unconfirmed)
	}

	// Archiving app-01 takes its findings and gaps off the summary.
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/app-01/archive", f.admin, nil); code != http.StatusOK {
		t.Fatalf("archive: %d", code)
	}
	if code := f.get(t, "/api/v1/summary", &s); code != http.StatusOK || s.Hosts != 3 || s.NotInstallable.Findings != 0 ||
		s.KEV.Advisories != 1 || len(s.Gaps) != 3 {
		t.Errorf("after archive: %d %+v", code, s)
	}
}

func TestWatchlist(t *testing.T) {
	f := setup(t)
	var w WatchlistResponse
	if code := f.get(t, "/api/v1/watchlist", &w); code != http.StatusOK || w.Items == nil || len(w.Items) != 0 {
		t.Fatalf("empty: %d %+v", code, w)
	}
	f.seed(t)
	if code := f.get(t, "/api/v1/watchlist", &w); code != http.StatusOK {
		t.Fatalf("watchlist: %d", code)
	}
	want := []WatchItemInfo{{Ecosystem: "Debian:bookworm", Source: "libxml2", Hosts: []string{"app-01", "db-01", "web-01", "web-02"},
		Advisories: 2, KEV: 1, Unimportant: 1}}
	if !reflect.DeepEqual(w.Items, want) || w.KEV != nil {
		t.Errorf("got %+v\nwant %+v", w, want)
	}

	// raw (level 3): the IDs, and the KEV entries no action fixes with
	// CISA's texts.
	if code := f.get(t, "/api/v1/watchlist?raw=true", &w); code != http.StatusOK {
		t.Fatalf("raw: %d", code)
	}
	want[0].AdvisoryIDs = []string{actiontest.LibxmlKEV, actiontest.LibxmlMinor}
	if !reflect.DeepEqual(w.Items, want) || len(w.KEV) != 2 {
		t.Fatalf("raw: %+v", w)
	}
	lx := w.KEV[0]
	if lx.CVE != actiontest.LibxmlKEV || !slices.Equal(lx.Hosts, []string{"app-01", "db-01", "web-01", "web-02"}) ||
		!slices.Equal(lx.Sources, []string{"libxml2 (Debian bookworm)"}) || !slices.Equal(lx.Why, []string{"no fix in Debian yet (Debian urgency: high)"}) ||
		lx.KEV.RequiredAction != actiontest.KEVAction || lx.KEV.Notes != actiontest.KEVNotes || !lx.KEV.Ransomware || lx.KEV.DueDate != "2099-02-05" {
		t.Errorf("libxml2 %+v", lx)
	}
	if pk := w.KEV[1]; pk.CVE != actiontest.PolkitCVE || !slices.Equal(pk.Hosts, []string{"app-01"}) ||
		!slices.Equal(pk.Why, []string{"fix not installable: " + match.AptUnknown}) {
		t.Errorf("polkit %+v", pk)
	}
}

func TestUnconfirmed(t *testing.T) {
	f := setup(t)
	var u UnconfirmedResponse
	if code := f.get(t, "/api/v1/unconfirmed", &u); code != http.StatusOK || u.Items == nil || len(u.Items) != 0 {
		t.Fatalf("empty: %d %+v", code, u)
	}
	f.seed(t)
	if code := f.get(t, "/api/v1/unconfirmed", &u); code != http.StatusOK {
		t.Fatalf("unconfirmed: %d", code)
	}
	hosts := []string{"app-01", "db-01", "web-01", "web-02"}
	want := []UnconfirmedItemInfo{
		{Ecosystem: "Debian:bookworm", Source: "libxml2", Cause: actions.KEVUnimportant, Hosts: hosts,
			Advisories: []string{actiontest.LibxmlKEVMinor}, KEV: 1, Reasons: []string{actions.KEVUnimportant},
			Links: []string{"https://security-tracker.debian.org/tracker/" + actiontest.LibxmlKEVMinor}},
		{Ecosystem: "Debian:bookworm", Source: "libxml2", Cause: match.UnconfirmedUndetermined, Hosts: hosts,
			Advisories: []string{actiontest.LibxmlUndetermined},
			Reasons:    []string{"Debian has not determined yet whether libxml2 in bookworm is affected"}}}
	if !reflect.DeepEqual(u.Items, want) {
		t.Errorf("got %+v\nwant %+v", u.Items, want)
	}
}

func TestSupportEnding(t *testing.T) {
	in := actions.Input{
		Hosts: map[string]store.Host{"a": {Name: "web-01"}, "b": {Name: "web-02"}, "c": {Name: "old-01"}},
		States: map[string]store.MatchState{
			"a": {OSSupport: store.OSSupport{Status: store.SupportEnding, Product: "debian", Cycle: "12", Ends: "2026-06-10", Reason: "LTS ends"}},
			"b": {OSSupport: store.OSSupport{Status: store.SupportEnding, Product: "debian", Cycle: "12", Ends: "2026-06-10", Reason: "LTS ends"}},
			"c": {OSSupport: store.OSSupport{Status: store.SupportEnded, Product: "debian", Cycle: "11", Ends: "2026-08-31"}}, // an action
			"x": {OSSupport: store.OSSupport{Status: store.SupportEnding, Product: "debian", Cycle: "12"}},                    // archived
		},
	}
	want := []SupportEndingInfo{{OS: "Debian 12", Ends: "2026-06-10", Hosts: []string{"web-01", "web-02"}, Reason: "LTS ends"}}
	if got := supportEnding(in); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}

func TestSummarySentence(t *testing.T) {
	ok := time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		s    SummaryResponse
		want string
	}{
		{SummaryResponse{Hosts: 1}, "1 host: no open actions."},
		{SummaryResponse{Hosts: 2, Actions: SummaryActions{Open: 1, P2: 1, Hosts: 1},
			SupportEnding: []SupportEndingInfo{{OS: "Debian 12", Ends: "2026-06-10", Hosts: []string{"a"}}},
			Feeds: []FeedFreshness{{Title: "CISA KEV", State: feeds.StateOK, LastSuccess: &ok}, {Title: "EPSS", State: feeds.StateStale},
				{Title: "endoflife.date", State: feeds.StateOK, LastError: "HTTP 502"}, {Title: "Debian Security Tracker", State: feeds.StateNoData}}},
			"2 hosts: 1 open action (1 P2) on 1 host; support for Debian 12 ends 2026-06-10 (1 host); " +
				"feed data: EPSS stale, endoflife.date failing, Debian Security Tracker not imported yet."},
	} {
		if got := summarySentence(tc.s); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
}
