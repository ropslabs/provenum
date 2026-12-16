package match

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
)

var eltsBullseye = model.AptList{ID: "deb.freexian.com_extended-lts_dists_bullseye_main_binary-amd64", Origin: "Freexian",
	Label: "Freexian-Extended-LTS", Suite: "bullseye", Codename: "bullseye", Component: "main"}

func TestOSSupport(t *testing.T) {
	m, err := feeds.LoadEOLMap()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	fresh := store.FeedState{Name: feeds.EOLFeed, Gen: 1, LastSuccess: now.Add(-time.Hour)}
	ubuntu := []store.EOLRelease{
		{Product: "ubuntu", Release: "24.04", Codename: "Noble Numbat", LTS: true, EOASFrom: "2029-05-31", EOLFrom: "2029-05-31", EOESFrom: "2034-04-25"},
		{Product: "ubuntu", Release: "20.04", Codename: "Focal Fossa", LTS: true, EOASFrom: "2022-10-01", EOLFrom: "2025-05-31", EOL: true, EOESFrom: "2030-04-23"},
		{Product: "ubuntu", Release: "14.04", Codename: "Trusty Tahr", LTS: true, EOLFrom: "2019-04-25", EOL: true, EOESFrom: "2024-04-25"},
	}
	debian := func(version, codename string, lists []model.AptList, known bool, rows ...store.EOLRelease) supportInput {
		if rows == nil {
			rows = debianEOL
		}
		return supportInput{osID: "debian", versionID: version, codename: codename, osName: "Debian " + version,
			lists: lists, listsKnown: known, eolState: fresh, eolRows: rows, staleAfter: 72 * time.Hour, now: now}
	}
	main := []model.AptList{{ID: "main", Origin: "Debian", Label: "Debian", Codename: "bullseye"}}
	for _, tc := range []struct {
		name   string
		in     supportInput
		status string
		ends   string
		reason string
	}{
		{"supported", debian("12", "bookworm", main, true), store.SupportSupported, "2028-06-30",
			"Debian 12: LTS until 2028-06-30 per endoflife.date"},
		// Regular security support ended on 2026-07-11, LTS runs: supported.
		{"LTS counts as supported", debian("12", "bookworm", nil, false), store.SupportSupported, "2028-06-30", "LTS until 2028-06-30"},
		{"ending within 90 days", debian("12", "bookworm", main, true,
			store.EOLRelease{Product: "debian", Release: "12", EOLFrom: "2027-03-01"}), store.SupportEnding, "2027-03-01",
			"Debian 12: LTS ends on 2027-03-01 (in 84 days) per endoflife.date"},
		{"ended: os-migration", debian("11", "bullseye", main, true), store.SupportEnded, "2026-08-31",
			"Debian 11: LTS ended on 2026-08-31 per endoflife.date"},
		{"ends today", debian("12", "bookworm", main, true,
			store.EOLRelease{Product: "debian", Release: "12", EOLFrom: "2026-12-07"}), store.SupportEnded, "2026-12-07", "LTS ended on 2026-12-07"},
		{"no date, flagged end of life", debian("12", "bookworm", main, true,
			store.EOLRelease{Product: "debian", Release: "12", EOL: true}), store.SupportEnded, "", "Debian 12: LTS has ended per endoflife.date"},
		{"no date, not flagged", debian("12", "bookworm", main, true,
			store.EOLRelease{Product: "debian", Release: "12"}), store.SupportSupported, "", "no end of LTS announced"},
		{"ELTS sources: extended, no os-migration", debian("11", "bullseye", append(slices.Clone(main), eltsBullseye), true),
			store.SupportExtended, "2031-06-30", "LTS ended on 2026-08-31 per endoflife.date; ELTS sources configured: ELTS until 2031-06-30"},
		{"ELTS sources of another release", debian("11", "bullseye", []model.AptList{{Origin: "Freexian", Label: "Freexian-Extended-LTS", Codename: "buster"}}, true),
			store.SupportEnded, "2026-08-31", "LTS ended"},
		{"ELTS list unreadable", debian("11", "bullseye", []model.AptList{{Origin: "Freexian", Label: "Freexian-Extended-LTS", Codename: "bullseye", Error: "truncated"}}, true),
			store.SupportEnded, "2026-08-31", "LTS ended"},
		{"ELTS ended too", debian("10", "buster", []model.AptList{{Origin: "Freexian", Label: "Freexian-Extended-LTS", Codename: "buster"}}, true,
			store.EOLRelease{Product: "debian", Release: "10", EOLFrom: "2024-06-30", EOL: true, EOESFrom: "2026-06-30"}), store.SupportEnded, "2024-06-30", "LTS ended on 2024-06-30"},
		{"ELTS unknown: aptsources failed", debian("11", "bullseye", nil, false), store.SupportUnknown, "2026-08-31",
			"LTS ended on 2026-08-31 per endoflife.date; whether ELTS sources are configured is unknown (aptsources failed)"},
		{"EOL data stale", func() supportInput {
			in := debian("11", "bullseye", main, true)
			in.eolState.LastSuccess = now.Add(-73 * time.Hour)
			return in
		}(), store.SupportUnknown, "", "the endoflife.date data is stale (last checked 2026-12-04 11:00:00 UTC): support end unknown"},
		{"no EOL data", func() supportInput {
			in := debian("11", "bullseye", main, true)
			in.eolState = store.FeedState{}
			return in
		}(), store.SupportUnknown, "", "no endoflife.date data yet"},
		{"release not in the EOL data", debian("14", "forky", main, true), store.SupportUnknown, "", "debian 14 is not in the endoflife.date data"},
		{"testing: no VERSION_ID", debian("", "forky", main, true), store.SupportUnknown, "", "has no VERSION_ID"},
		{"Ubuntu supported", supportInput{osID: "ubuntu", versionID: "24.04", osName: "Ubuntu 24.04", listsKnown: true,
			eolState: fresh, eolRows: ubuntu, staleAfter: 72 * time.Hour, now: now}, store.SupportSupported, "2029-05-31", "standard security maintenance until 2029-05-31"},
		// ESM is decided with Ubuntu support (M3b): no os-migration meanwhile.
		{"Ubuntu in ESM: not checked yet", supportInput{osID: "ubuntu", versionID: "20.04", osName: "Ubuntu 20.04", listsKnown: true,
			eolState: fresh, eolRows: ubuntu, staleAfter: 72 * time.Hour, now: now}, store.SupportUnknown, "2025-05-31",
			"standard security maintenance ended on 2025-05-31 per endoflife.date; ESM (Ubuntu Pro) until 2030-04-23 is not checked yet"},
		{"Ubuntu after ESM", supportInput{osID: "ubuntu", versionID: "14.04", osName: "Ubuntu 14.04", listsKnown: true,
			eolState: fresh, eolRows: ubuntu, staleAfter: 72 * time.Hour, now: now}, store.SupportEnded, "2019-04-25", "ended on 2019-04-25"},
		{"other OS", supportInput{osID: "alpine", versionID: "3.20", osName: "Alpine Linux 3.20", now: now}, store.SupportUnknown, "", "no support data for Alpine Linux 3.20"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := osSupport(m, tc.in)
			if got.Status != tc.status || got.Ends != tc.ends || !strings.Contains(got.Reason, tc.reason) {
				t.Errorf("got %+v\nwant status %s, ends %q, reason containing %q", got, tc.status, tc.ends, tc.reason)
			}
		})
	}
}

// TestContainerSupport: a container's base OS like a host's; ELTS is not
// checked in containers, so a release whose LTS ended is unknown there.
func TestContainerSupport(t *testing.T) {
	m, err := feeds.LoadEOLMap()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	fresh := store.FeedState{Name: feeds.EOLFeed, Gen: 1, LastSuccess: now.Add(-time.Hour)}
	for _, tc := range []struct {
		w      store.Workload
		status string
		reason string
	}{
		{store.Workload{OSID: "debian", OSVersionID: "12", OSCodename: "bookworm"}, store.SupportSupported,
			"debian 12: LTS until 2028-06-30 per endoflife.date"},
		{store.Workload{OSID: "debian", OSVersionID: "11", OSCodename: "bullseye"}, store.SupportUnknown,
			"debian 11: LTS ended on 2026-08-31 per endoflife.date; whether ELTS sources are configured in the container is not checked"},
		{store.Workload{OSID: "alpine", OSVersionID: "3.20"}, store.SupportUnknown, "no support data for alpine 3.20"},
	} {
		got := ContainerSupport(m, tc.w, fresh, debianEOL, 72*time.Hour, now)
		if got.Status != tc.status || got.Reason != tc.reason {
			t.Errorf("%s %s: got %+v, want %s %q", tc.w.OSID, tc.w.OSVersionID, got, tc.status, tc.reason)
		}
	}
}

// ADR 0011: a release that left the tracker keeps its frozen data; once its
// support end per endoflife.date is reached, its hosts go to os-migration
// (status ended). The open finding stays open.
func TestFrozenReleaseEnded(t *testing.T) {
	e := newEnv(t)
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	rows := []store.DebianAdvisory{adv("openssl", "CVE-2099-0001", "open", "")}
	e.mustTracker(bookworm, rows...)
	e.match()

	// The tracker drops bookworm before its LTS ends.
	e.frozenTracker(bookworm, "bookworm", e.now, rows...)
	e.match()
	if st := e.state(); st.OSSupport.Status != store.SupportSupported || !slices.ContainsFunc(details(st.Gaps), func(g string) bool {
		return strings.HasPrefix(g, "advisory data for bookworm is out of date")
	}) {
		t.Fatalf("frozen, supported: %+v", st)
	}

	// endoflife.date now says LTS ended: os-migration.
	ended := slices.Clone(debianEOL)
	ended[1].EOLFrom, ended[1].EOL = "2026-12-01", true
	e.eol(e.now, ended...)
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	if r := e.match(); r.Closed != 0 {
		t.Fatalf("closed: %+v", r)
	}
	st := e.state()
	if st.OSSupport.Status != store.SupportEnded || st.OSSupport.Reason != "Debian GNU/Linux 12 (bookworm): LTS ended on 2026-12-01 per endoflife.date" {
		t.Fatalf("support %+v", st.OSSupport)
	}
	e.wantState("CVE-2099-0001", store.FindingAffected)
}

// A release Provenum never had advisory data for (Debian 11 after its LTS)
// still gets its support status: os-migration, or ELTS.
func TestSupportWithoutAdvisoryData(t *testing.T) {
	e := newEnv(t)
	e.release = "bullseye"
	e.scan([]model.Package{pkg("libssl1.1", "openssl", "1.1.1w-0+deb11u1")})
	e.mustTracker(bookworm)
	if r := e.match(); r.Status != store.MatchNoAdvisoryData {
		t.Fatalf("result %+v", r)
	}
	if st := e.state(); st.OSSupport.Status != store.SupportEnded || st.OSSupport.Ends != "2026-08-31" {
		t.Fatalf("support %+v", st.OSSupport)
	}

	e.lists = []model.AptList{eltsBullseye}
	e.scan([]model.Package{pkg("libssl1.1", "openssl", "1.1.1w-0+deb11u1")})
	e.match()
	st := e.state()
	if st.OSSupport.Status != store.SupportExtended || !slices.Contains(details(st.Gaps), "ELTS active, no advisory data") {
		t.Fatalf("ELTS: %+v", st)
	}
}

// ARCHITECTURE §5.3: upstream EOL never applies to distro-packaged
// software. nginx 1.22 is end of life upstream, but Debian 12 packages
// and patches it: the host is supported, with no EOL gap or finding.
func TestNoUpstreamEOLForDistroPackages(t *testing.T) {
	e := newEnv(t)
	e.eol(e.now, append(slices.Clone(debianEOL),
		store.EOLRelease{Product: "nginx", Release: "1.22", EOLFrom: "2023-05-23", EOL: true, Latest: "1.22.1"})...)
	e.scan([]model.Package{pkg("nginx", "nginx", "1.22.1-9+deb12u3")})
	e.mustTracker(bookworm)
	e.match()
	st := e.state()
	if st.OSSupport.Status != store.SupportSupported {
		t.Fatalf("support %+v", st.OSSupport)
	}
	for _, g := range details(st.Gaps) {
		if strings.Contains(g, "nginx") || strings.Contains(g, "support") {
			t.Errorf("gap %q", g)
		}
	}
	if f := e.findings(); len(f) != 0 {
		t.Errorf("findings %+v", f)
	}
}

func TestUntilNextDay(t *testing.T) {
	for _, tc := range []struct {
		now  time.Time
		want time.Duration
	}{
		{time.Date(2026, 12, 7, 23, 0, 0, 0, time.UTC), time.Hour + time.Minute},
		{time.Date(2026, 12, 7, 0, 0, 30, 0, time.UTC), 24*time.Hour + 30*time.Second},
		{time.Date(2026, 12, 7, 1, 0, 0, 0, time.FixedZone("CET", 3600)), 24*time.Hour + time.Minute},
	} {
		if got := untilNextDay(tc.now); got != tc.want {
			t.Errorf("%v: %v, want %v", tc.now, got, tc.want)
		}
	}
}
