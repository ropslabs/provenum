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
		empty.Sentence != "0 hosts: no alerts; feed data current." || empty.KEV.Packages == nil || empty.Gaps == nil {
		t.Fatalf("empty: %d %+v", code, empty)
	}
	f.seed(t)

	var s SummaryResponse
	if code := f.get(t, "/api/v1/summary", &s); code != http.StatusOK {
		t.Fatalf("summary: %d", code)
	}
	want := "4 hosts: 3 alerts (2 P0, 1 P1) on 3 hosts; routine updates on 3 hosts; 2 known exploited vulnerabilities without a fix to install; " +
		"2 published fixes not installable; 8 findings unconfirmed (1 in CISA KEV), to review; 4 hosts with coverage gaps; feed data current."
	if s.Sentence != want {
		t.Errorf("sentence\n got %q\nwant %q", s.Sentence, want)
	}
	if s.Hosts != 4 || s.Alerts != (AlertCount{Open: 3, P0: 2, P1: 1, Hosts: 3}) {
		t.Errorf("counts %d %+v", s.Hosts, s.Alerts)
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
	// No counts of advisories without a fix on the home screen (ADR 0015):
	// GET /api/v1/no-fix lists them.
	if strings.Contains(string(raw), `"watchlist"`) || strings.Contains(string(raw), `"no_fix"`) {
		t.Errorf("no-fix counts in the summary: %s", raw)
	}
	// LibxmlKEVMinor (in KEV, Debian: unimportant, no fix) is unconfirmed,
	// not on the KEV list, nor on "No fix yet" (decided 2026-12-08).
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

func TestNoFix(t *testing.T) {
	f := setup(t)
	var w NoFixResponse
	if code := f.get(t, "/api/v1/no-fix", &w); code != http.StatusOK || w.Items == nil || len(w.Items) != 0 {
		t.Fatalf("empty: %d %+v", code, w)
	}
	f.seed(t)
	if code := f.get(t, "/api/v1/no-fix", &w); code != http.StatusOK {
		t.Fatalf("no-fix: %d", code)
	}
	want := []NoFixItemInfo{{Ecosystem: "Debian:bookworm", Source: "libxml2", Hosts: []string{"app-01", "db-01", "web-01", "web-02"},
		Advisories: 2, KEV: 1, Unimportant: 1}}
	if !reflect.DeepEqual(w.Items, want) || w.KEV != nil {
		t.Errorf("got %+v\nwant %+v", w, want)
	}

	// raw (level 3): the IDs, and the KEV entries no action fixes with
	// CISA's texts.
	if code := f.get(t, "/api/v1/no-fix?raw=true", &w); code != http.StatusOK {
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

// Routine updates (ADR 0015): one line for the fleet at level 0, one per
// host at level 1; app-01's are unknown (aptsources failed), not "up to
// date".
func TestRoutine(t *testing.T) {
	f := setup(t)
	var empty RoutineResponse
	if code := f.get(t, "/api/v1/routine", &empty); code != http.StatusOK || empty.Hosts == nil || len(empty.Hosts) != 0 {
		t.Fatalf("empty: %d %+v", code, empty)
	}
	f.seed(t)
	var s SummaryResponse
	f.get(t, "/api/v1/summary", &s)
	want := RoutineSummary{Line: "3 hosts have pending updates → apt upgrade (1 host unknown)", Hosts: 3, Packages: 4, After: 1, Restart: 1,
		Unknown: 1, Sources: []CauseHosts{{Cause: "security repository not configured (no source for bookworm-security)", Hosts: 1}}}
	if !reflect.DeepEqual(s.Routine, want) {
		t.Errorf("summary\n got %+v\nwant %+v", s.Routine, want)
	}
	var r RoutineResponse
	if code := f.get(t, "/api/v1/routine", &r); code != http.StatusOK {
		t.Fatalf("routine: %d", code)
	}
	var lines []string
	for _, h := range r.Hosts {
		lines = append(lines, h.Line)
	}
	wantLines := []string{
		"db-01 · add security repository bookworm-security, then apt upgrade",
		"web-01 · 2 packages pending · then restart nginx.service",
		"web-02 · 2 packages pending",
		"app-01 · pending updates unknown: " + match.AptUnknown,
	}
	if !slices.Equal(lines, wantLines) {
		t.Errorf("lines\n%q\nwant\n%q", lines, wantLines)
	}
}

// The old name answers for one release, with a deprecation note (ADR 0015).
func TestWatchlistDeprecated(t *testing.T) {
	f := setup(t)
	code, body, h := f.do(t, http.MethodGet, "/api/v1/watchlist", f.admin, nil)
	if code != http.StatusOK || h.Get("Deprecation") != "true" || h.Get("Link") != `</api/v1/no-fix>; rel="successor-version"` ||
		body["items"] == nil {
		t.Errorf("%d %v %v", code, h, body)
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
		{SummaryResponse{Hosts: 1}, "1 host: no alerts."},
		{SummaryResponse{Hosts: 2, Alerts: AlertCount{Open: 1, P1: 1, Hosts: 1}, Routine: RoutineSummary{Hosts: 2},
			SupportEnding: []SupportEndingInfo{{OS: "Debian 12", Ends: "2026-06-10", Hosts: []string{"a"}}},
			Feeds: []FeedFreshness{{Title: "CISA KEV", State: feeds.StateOK, LastSuccess: &ok}, {Title: "EPSS", State: feeds.StateStale},
				{Title: "endoflife.date", State: feeds.StateOK, LastError: "HTTP 502"}, {Title: "Debian Security Tracker", State: feeds.StateNoData}}},
			"2 hosts: 1 alert (1 P1) on 1 host; routine updates on 2 hosts; support for Debian 12 ends 2026-06-10 (1 host); " +
				"feed data: EPSS stale, endoflife.date failing, Debian Security Tracker not imported yet."},
	} {
		if got := summarySentence(tc.s); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
}

// TestSummaryImageActions: a running container whose image has a fix in
// its distribution is an image action, counted with the alerts and their
// hosts, not a container alert; its targets are containers, and the
// container list names it. No advisory ID at level 0 or 1 (ADR 0014).
func TestSummaryImageActions(t *testing.T) {
	f := setup(t)
	fl := f.seed(t)
	var before HostInfo
	if code := f.get(t, "/api/v1/hosts/web-02", &before); code != http.StatusOK || before.Actions == nil {
		t.Fatalf("host: %d %+v", code, before.Actions)
	}
	if err := actiontest.SeedContainers(t.Context(), f.st, time.Unix(f.now.Load(), 0).UTC(), fl); err != nil {
		t.Fatal(err)
	}
	// The Docker host's page counts the image action with its alerts, and
	// its action list (actions with the host among their hosts) has it.
	var host HostInfo
	if code := f.get(t, "/api/v1/hosts/web-02", &host); code != http.StatusOK ||
		*host.Actions != (HostActions{Alerts: before.Actions.Alerts + 1, Planned: before.Actions.Planned, Top: 0}) {
		t.Errorf("host web-02: before %+v, after %+v", before.Actions, host.Actions)
	}
	var all ActionsResponse
	if code := f.get(t, "/api/v1/actions?priority=all", &all); code != http.StatusOK {
		t.Fatalf("actions: %d", code)
	}
	if i := slices.IndexFunc(all.Actions, func(a ActionInfo) bool { return a.Kind == "image-refresh" }); i < 0 ||
		!slices.Equal(all.Actions[i].Hosts, []string{"web-02"}) {
		t.Errorf("no image action for web-02 in %+v", all.Actions)
	}
	var s SummaryResponse
	if code := f.get(t, "/api/v1/summary", &s); code != http.StatusOK {
		t.Fatalf("summary: %d", code)
	}
	if len(s.ContainerAlerts) != 0 {
		t.Errorf("container alerts: %+v", s.ContainerAlerts)
	}
	// web-02 has an alert action on the host too (polkit): a host counts once.
	if s.Alerts != (AlertCount{Open: 4, P0: 3, P1: 1, Hosts: 3}) {
		t.Errorf("alerts %+v", s.Alerts)
	}
	if !strings.HasPrefix(s.Sentence, "4 hosts: 4 alerts (3 P0, 1 P1) on 3 hosts;") {
		t.Errorf("sentence %q", s.Sentence)
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "CVE-") {
		t.Errorf("an advisory ID in the summary: %s", raw)
	}

	id := store.ActionID("image-refresh:app:1.0")
	var d ActionDetail
	if code := f.get(t, "/api/v1/actions/"+id, &d); code != http.StatusOK {
		t.Fatalf("action: %d", code)
	}
	if d.Kind != "image-refresh" || d.Priority != 0 || !reflect.DeepEqual(d.Hosts, []string{"web-02"}) || len(d.Targets) != 1 ||
		d.Targets[0].Container != "app" || d.Targets[0].Host != "web-02" || d.Targets[0].Use != "" {
		t.Errorf("image action: %+v", d)
	}
	var cs ContainersResponse
	if code := f.get(t, "/api/v1/containers", &cs); code != http.StatusOK {
		t.Fatalf("containers: %d", code)
	}
	for _, c := range cs.Containers {
		switch {
		case c.Name == "app" && (len(c.Actions) != 1 || c.Actions[0].ID != id || c.Actions[0].Kind != "image-refresh" || c.Alert != nil):
			t.Errorf("app: actions %+v, alert %+v", c.Actions, c.Alert)
		case c.Name == "old" && c.Actions != nil:
			t.Errorf("a stopped container is no target: %+v", c.Actions)
		}
	}
}
