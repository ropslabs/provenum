package feeds

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

func TestEOLMapLoads(t *testing.T) {
	m, err := LoadEOLMap()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(m.ProductNames(), " "); got != "debian ubuntu" {
		t.Errorf("products %q", got)
	}
	if f := m.Feeds["debian-tracker"]; f.Product != "debian" || f.Release != "codename" {
		t.Errorf("debian-tracker %+v", f)
	}
	// LTS counts as supported (ROADMAP): Debian's support end is eolFrom,
	// the end of LTS, not eoasFrom.
	if date, _ := m.SupportEnd(store.EOLRelease{Product: "debian", EOASFrom: "2026-07-11", EOLFrom: "2028-06-30", EOESFrom: "2033-06-30"}); date != "2028-06-30" {
		t.Errorf("debian support end %q", date)
	}
	for _, bad := range []string{
		"products: {}",
		"products: {debian: {support_end: lts}}",
		"products: {debian: {support_end: eol}}\nfeeds: {debian-tracker: {product: ubuntu, release: codename}}",
		"products: {debian: {support_end: eol}}\nos: {debian: {product: debian, cycle: version}}",
		"products: {debian: {support_end: eol}}\nunknown: 1",
	} {
		if _, err := parseEOLMap([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if codenameKey("Noble Numbat") != "noble" || codenameKey("Bookworm") != "bookworm" || codenameKey("") != "" {
		t.Error("codenameKey")
	}
}

// newEndFixture is a tracker fixture whose server also has the endoflife
// feed (never fetched here; its data is seeded with seedEOL).
func newEndFixture(t *testing.T, releases ...string) *fixture {
	t.Helper()
	f := newTrackerFixture(t, releases...)
	eolSrc := Defaults()[2]
	eolSrc.URL = f.ts.URL + "/eol.json"
	svc, err := New(context.Background(), f.st, f.svc.log, []Source{f.src, eolSrc}, f.svc.o)
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	return f
}

// seedEOL makes rows the current endoflife.date data, last checked at checked.
func (f *fixture) seedEOL(t *testing.T, checked time.Time, rows ...store.EOLRelease) {
	t.Helper()
	ctx := context.Background()
	gen, err := f.st.BeginFeedImport(ctx, EOLFeed)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.InsertEOLReleases(ctx, gen, rows); err != nil {
		t.Fatal(err)
	}
	st := store.FeedState{Name: EOLFeed, Gen: gen, LastAttempt: checked, LastSuccess: checked, LastChange: checked, Records: int64(len(rows))}
	if err := f.st.CommitFeedImport(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) syncTracker(t *testing.T, force bool) error {
	t.Helper()
	f.now = f.now.Add(7 * time.Hour)
	return f.svc.Sync(context.Background(), []string{"debian-tracker"}, force, "user:admin")
}

// A release that leaves the tracker after its support end (LTS included)
// per fresh endoflife.date data is expected: the import is accepted
// without --force (ADR 0011). Any other disappearance stays rejected.
func TestTrackerReleaseEnded(t *testing.T) {
	bookworm := store.EOLRelease{Product: "debian", Release: "12", Codename: "Bookworm", EOASFrom: "2026-07-11", EOLFrom: "2028-06-30", EOESFrom: "2033-06-30"}
	trixie := func(eoas, eol string, isEOL bool) store.EOLRelease {
		return store.EOLRelease{Product: "debian", Release: "13", Codename: "Trixie", EOASFrom: eoas, EOLFrom: eol, EOL: isEOL}
	}
	// The fixture's clock: 2026-12-06 12:00 UTC, +7h per sync; the second
	// sync, which drops releases, runs on 2026-12-07 at 02:00.
	const today = "2026-12-07"
	type seed struct {
		age  time.Duration // since the last successful endoflife.date check
		rows []store.EOLRelease
	}
	for _, tc := range []struct {
		name     string
		releases []string // configured tracker releases
		seed     *seed
		missing  []string // releases that leave the tracker data
		err      string   // "": accepted without --force
		ended    string   // in the audit detail when accepted
	}{
		{name: "LTS ended: accepted", seed: &seed{time.Hour, []store.EOLRelease{bookworm, trixie("2026-01-01", "2026-12-01", true)}},
			missing: []string{"trixie"}, ended: "trixie: debian 13 support ended on 2026-12-01 per endoflife.date"},
		{name: "ends today: accepted", seed: &seed{time.Hour, []store.EOLRelease{bookworm, trixie("2026-01-01", today, false)}},
			missing: []string{"trixie"}, ended: "support ended on " + today},
		{name: "no date, flagged end of life: accepted", seed: &seed{time.Hour, []store.EOLRelease{bookworm, trixie("", "", true)}},
			missing: []string{"trixie"}, ended: "trixie: debian 13 support has ended per endoflife.date"},
		{name: "regular support ended, LTS not: rejected", seed: &seed{time.Hour, []store.EOLRelease{bookworm, trixie("2026-01-01", "2030-06-30", false)}},
			missing: []string{"trixie"}, err: "releases missing that the last good import had: trixie (trixie: debian 13 is supported until 2030-06-30 per endoflife.date)"},
		{name: "no date, not flagged: rejected", seed: &seed{time.Hour, []store.EOLRelease{bookworm, trixie("", "", false)}},
			missing: []string{"trixie"}, err: "endoflife.date has no support end for debian 13"},
		{name: "stale EOL data: rejected", seed: &seed{73 * time.Hour, []store.EOLRelease{bookworm, trixie("2026-01-01", "2026-12-01", true)}},
			missing: []string{"trixie"}, err: "the endoflife.date data is stale (last checked 2026-12-04 01:00:00 UTC)"},
		{name: "no EOL data: rejected",
			missing: []string{"trixie"}, err: "no endoflife.date data yet"},
		{name: "release not in the EOL data: rejected", seed: &seed{time.Hour, []store.EOLRelease{bookworm}},
			missing: []string{"trixie"}, err: "trixie: not in the endoflife.date data for debian"},
		{name: "one of two ended: rejected, the other named", releases: []string{"bookworm", "sid", "trixie"},
			seed:    &seed{time.Hour, []store.EOLRelease{bookworm, trixie("2026-01-01", "2026-12-01", true)}},
			missing: []string{"sid", "trixie"}, err: "releases missing that the last good import had: sid (sid: not in the endoflife.date data for debian)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEndFixture(t, tc.releases...)
			ctx := context.Background()
			if err := f.syncTracker(t, false); err != nil {
				t.Fatal(err)
			}
			before := f.tracker(t)
			if tc.seed != nil {
				// The sync below runs 7h after now.
				f.seedEOL(t, f.now.Add(7*time.Hour-tc.seed.age), tc.seed.rows...)
			}
			data := trackerFixtureData(t)
			for _, r := range tc.missing {
				data = withoutRelease(t, data, r)
			}
			f.srv.set(data)
			err := f.syncTracker(t, false)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err %v, want %q", err, tc.err)
				}
				if tr := f.tracker(t); tr.Gen != before.Gen {
					t.Fatalf("rejected import became current: %+v", tr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tr := f.tracker(t); tr.Gen != before.Gen+1 || strings.Join(tr.Releases, " ") != "bookworm" {
				t.Fatalf("state %+v", tr)
			}
			audit, err := f.st.ListAudit(ctx, 1)
			if err != nil || len(audit) != 1 || audit[0].Action != "feed.release-ended" || audit[0].Actor != "provenum" ||
				audit[0].Target != "feed:debian-tracker" {
				t.Fatalf("audit %+v %v", audit, err)
			}
			var detail struct{ Ended []string }
			if err := json.Unmarshal([]byte(audit[0].Detail), &detail); err != nil || len(detail.Ended) != 1 || !strings.Contains(detail.Ended[0], tc.ended) {
				t.Fatalf("audit detail %s, want %q", audit[0].Detail, tc.ended)
			}
		})
	}
}

// Without the ended release's records the import may be smaller than the
// shrink rule allows against the whole last import.
func TestPlausibleShrinkWithEndedRelease(t *testing.T) {
	src := Source{Name: "debian-tracker", HasReleases: true, MaxShrink: 0.5}
	prev := store.FeedState{Gen: 1, Records: 150_000, Releases: []string{"bookworm", "trixie"}}
	ended := func(string) (bool, string) { return true, "support ended" }
	notEnded := func(string) (bool, string) { return false, "supported" }

	next := store.FeedState{Records: 60_000, Releases: []string{"trixie"}}
	if got, err := plausible(src, prev, next, ended); err != nil || len(got) != 1 || got[0] != "bookworm: support ended" {
		t.Fatalf("ended release: %v %v", got, err)
	}
	if _, err := plausible(src, prev, next, notEnded); err == nil || !strings.Contains(err.Error(), "bookworm: supported") {
		t.Fatalf("not ended: %v", err)
	}
	// Still rejected when the remaining release lost records too.
	next.Records = 30_000
	if _, err := plausible(src, prev, next, ended); err == nil || !strings.Contains(err.Error(), "rejected as incomplete") {
		t.Fatalf("shrunk remaining release: %v", err)
	}
	// Feeds the map does not cover: unchanged.
	if _, err := plausible(src, prev, store.FeedState{Records: 150_000, Releases: []string{"trixie"}}, nil); err == nil ||
		err.Error() != "releases missing that the last good import had: bookworm" {
		t.Fatalf("unmapped feed: %v", err)
	}
}

const eolFixture = "../../../testdata/feeds/endoflife/products-full-excerpt.json"

func TestEOLSync(t *testing.T) {
	f := newFixture(t, func(s *Source, _ *Options) {
		url := s.URL
		*s = Defaults()[2]
		s.URL = url
	})
	ctx := context.Background()
	data, err := os.ReadFile(eolFixture)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.set(data)
	if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	states, err := f.st.FeedStates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st := states[EOLFeed]; st.Gen != 1 || st.Records != 11 || st.Dropped != 0 {
		t.Fatalf("state %+v", st)
	}
	rows, err := f.st.EOLReleases(ctx, "debian")
	if err != nil || len(rows) != 4 || rows[0].Release != "13" || rows[1].Codename != "Bookworm" || rows[1].EOLFrom != "2028-06-30" {
		t.Fatalf("debian rows %+v %v", rows, err)
	}

	// Without a product of eol_map.yaml the import is rejected, even forced.
	var doc map[string]json.RawMessage
	var products []map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(doc["result"], &products); err != nil {
		t.Fatal(err)
	}
	products = slices.DeleteFunc(products, func(p map[string]any) bool { return p["name"] == "ubuntu" })
	doc["result"], _ = json.Marshal(products)
	doc["total"], _ = json.Marshal(len(products))
	b, _ := json.Marshal(doc)
	f.srv.set(b)
	f.now = f.now.Add(25 * time.Hour)
	if err := f.svc.Sync(ctx, nil, true, "user:admin"); err == nil || !strings.Contains(err.Error(), "product ubuntu is not in the data") {
		t.Fatalf("err %v", err)
	}
	if rows, _ := f.st.EOLReleases(ctx, "ubuntu"); len(rows) != 5 {
		t.Fatalf("last good data gone: %d ubuntu rows", len(rows))
	}
}
