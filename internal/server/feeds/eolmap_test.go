package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
		"products: {debian: {support_end: eol}}",
		"products: {debian: {support_end: eol, support_name: LTS, extended_end: eoes, extended_name: ELTS}}",
		"products: {debian: {support_end: eol, support_name: LTS}}\nfeeds: {debian-tracker: {product: ubuntu, release: codename}}",
		"products: {debian: {support_end: eol, support_name: LTS}}\nos: {debian: {product: debian, cycle: version}}",
		"products: {debian: {support_end: eol, support_name: LTS}}\nunknown: 1",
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

// A release that leaves the tracker never blocks the others (ADR 0011):
// the import is accepted without --force, the other releases are current,
// and the missing release's last good rows are kept, frozen, with the time
// it went missing. The audit log says why it left, per fresh endoflife.date
// data (support ended or not); the os-migration of its hosts is tested in
// the matcher (TestFrozenRelease, TestOSSupport).
func TestTrackerReleaseEnded(t *testing.T) {
	bookworm := store.EOLRelease{Product: "debian", Release: "12", Codename: "Bookworm", EOASFrom: "2026-07-11", EOLFrom: "2028-06-30", EOESFrom: "2033-06-30"}
	trixie := func(eoas, eol string, isEOL bool) store.EOLRelease {
		return store.EOLRelease{Product: "debian", Release: "13", Codename: "Trixie", EOASFrom: eoas, EOLFrom: eol, EOL: isEOL}
	}
	// The fixture's clock: 2026-12-06 12:00 UTC, +7h per sync; the second
	// sync, which drops releases, runs on 2026-12-07 at 02:00.
	const today = "2026-12-07"
	missingSince := time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)
	type seed struct {
		age  time.Duration // since the last successful endoflife.date check
		rows []store.EOLRelease
	}
	for _, tc := range []struct {
		name     string
		releases []string // configured tracker releases
		seed     *seed
		missing  []string // releases that leave the tracker data
		why      []string // per missing release, in the audit detail
	}{
		{name: "LTS ended", seed: &seed{time.Hour, []store.EOLRelease{bookworm, trixie("2026-01-01", "2026-12-01", true)}},
			missing: []string{"trixie"}, why: []string{"trixie: debian 13 support ended on 2026-12-01 per endoflife.date"}},
		{name: "ends today", seed: &seed{time.Hour, []store.EOLRelease{bookworm, trixie("2026-01-01", today, false)}},
			missing: []string{"trixie"}, why: []string{"support ended on " + today}},
		{name: "no date, flagged end of life", seed: &seed{time.Hour, []store.EOLRelease{bookworm, trixie("", "", true)}},
			missing: []string{"trixie"}, why: []string{"trixie: debian 13 support has ended per endoflife.date"}},
		{name: "regular support ended, LTS not", seed: &seed{time.Hour, []store.EOLRelease{bookworm, trixie("2026-01-01", "2030-06-30", false)}},
			missing: []string{"trixie"}, why: []string{"trixie: debian 13 is supported until 2030-06-30 per endoflife.date"}},
		{name: "no date, not flagged", seed: &seed{time.Hour, []store.EOLRelease{bookworm, trixie("", "", false)}},
			missing: []string{"trixie"}, why: []string{"endoflife.date has no support end for debian 13"}},
		{name: "stale EOL data", seed: &seed{73 * time.Hour, []store.EOLRelease{bookworm, trixie("2026-01-01", "2026-12-01", true)}},
			missing: []string{"trixie"}, why: []string{"the endoflife.date data is stale (last checked 2026-12-04 01:00:00 UTC)"}},
		{name: "no EOL data",
			missing: []string{"trixie"}, why: []string{"no endoflife.date data yet"}},
		{name: "release not in the EOL data", seed: &seed{time.Hour, []store.EOLRelease{bookworm}},
			missing: []string{"trixie"}, why: []string{"trixie: not in the endoflife.date data for debian"}},
		{name: "two missing, one ended", releases: []string{"bookworm", "sid", "trixie"},
			seed:    &seed{time.Hour, []store.EOLRelease{bookworm, trixie("2026-01-01", "2026-12-01", true)}},
			missing: []string{"sid", "trixie"}, why: []string{"sid: not in the endoflife.date data for debian", "trixie: debian 13 support ended on 2026-12-01"}},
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
			full := trackerFixtureData(t)
			data := full
			for _, r := range tc.missing {
				data = withoutRelease(t, data, r)
			}
			f.srv.set(data)
			if err := f.syncTracker(t, false); err != nil {
				t.Fatalf("a missing release blocked the import: %v", err)
			}
			tr := f.tracker(t)
			if tr.Gen != before.Gen+1 || !slices.Equal(tr.Releases, before.Releases) || tr.Records != before.Records {
				t.Fatalf("state %+v, before %+v", tr, before)
			}
			for _, r := range tr.Releases {
				since, frozen := tr.Frozen(r)
				if want := slices.Contains(tc.missing, r); frozen != want || (frozen && !since.Equal(missingSince)) {
					t.Errorf("%s: frozen %v since %v, want frozen %v since %v", r, frozen, since, want, missingSince)
				}
				if tr.ReleaseState[r].Records != before.ReleaseState[r].Records || tr.ReleaseState[r].Records == 0 {
					t.Errorf("%s: %d records, %d before", r, tr.ReleaseState[r].Records, before.ReleaseState[r].Records)
				}
			}
			// The frozen rows are still read.
			if rows, err := f.st.DebianAdvisories(ctx, tc.missing[0], []string{"linux"}); err != nil || len(rows) == 0 {
				t.Fatalf("%s rows gone: %v", tc.missing[0], err)
			}
			audit, err := f.st.ListAudit(ctx, 10)
			if err != nil || len(audit) != 1 || audit[0].Action != "feed.release-missing" || audit[0].Actor != "provenum" ||
				audit[0].Target != "feed:debian-tracker" {
				t.Fatalf("audit %+v %v", audit, err)
			}
			var detail struct {
				Missing []string `json:"missing_releases"`
			}
			if err := json.Unmarshal([]byte(audit[0].Detail), &detail); err != nil || len(detail.Missing) != len(tc.why) {
				t.Fatalf("audit detail %s", audit[0].Detail)
			}
			for i, why := range tc.why {
				if !strings.Contains(detail.Missing[i], why) {
					t.Errorf("audit detail %q, want %q", detail.Missing[i], why)
				}
			}

			// Still missing: frozen since the first time, audited once.
			data = append(data[:len(data):len(data)], ' ') // a new download, same content
			f.srv.set(data)
			if err := f.syncTracker(t, false); err != nil {
				t.Fatal(err)
			}
			if since, frozen := f.tracker(t).Frozen(tc.missing[0]); !frozen || !since.Equal(missingSince) {
				t.Fatalf("second import: frozen %v since %v", frozen, since)
			}
			if audit, _ := f.st.ListAudit(ctx, 10); len(audit) != 1 {
				t.Fatalf("audited again: %+v", audit)
			}

			// Back in the data: current again.
			f.srv.set(full)
			if err := f.syncTracker(t, false); err != nil {
				t.Fatal(err)
			}
			for _, r := range tc.missing {
				if _, frozen := f.tracker(t).Frozen(r); frozen {
					t.Errorf("%s still frozen after it came back", r)
				}
			}
		})
	}
}

// The shrink rule compares each release the source still has with its own
// count; a frozen release neither hides nor causes a shrink.
func TestPlausibleShrinkPerRelease(t *testing.T) {
	src := Source{Name: "debian-tracker", HasReleases: true, MaxShrink: 0.5}
	since := time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)
	prev := store.FeedState{Gen: 1, Records: 150_000, ReleaseState: map[string]store.ReleaseState{
		"bookworm": {Records: 75_000}, "trixie": {Records: 75_000}}}
	next := func(bookworm, trixie int64, trixieFrozen bool) store.FeedState {
		st := store.FeedState{Records: bookworm + trixie, ReleaseState: map[string]store.ReleaseState{
			"bookworm": {Records: bookworm}, "trixie": {Records: trixie}}}
		if trixieFrozen {
			st.ReleaseState["trixie"] = store.ReleaseState{Records: trixie, MissingSince: since}
		}
		return st
	}
	if err := plausible(src, prev, next(70_000, 75_000, true)); err != nil {
		t.Fatalf("trixie frozen, bookworm complete: %v", err)
	}
	// The total (105,000) would pass; bookworm alone lost 60 %.
	if err := plausible(src, prev, next(30_000, 75_000, true)); err == nil || !strings.Contains(err.Error(), "bookworm: only 30000 records, 75000 in the last good import") {
		t.Fatalf("bookworm shrank: %v", err)
	}
	if err := plausible(src, prev, next(30_000, 30_000, false)); err == nil {
		t.Fatal("both shrank: accepted")
	}
	// One release shrank, though the total did not.
	if err := plausible(src, prev, next(140_000, 10_000, false)); err == nil || !strings.Contains(err.Error(), "trixie: only 10000") {
		t.Fatalf("trixie shrank: %v", err)
	}
	// A frozen release that comes back is compared with its frozen count.
	prevFrozen := prev
	prevFrozen.ReleaseState = map[string]store.ReleaseState{"bookworm": {Records: 75_000}, "trixie": {Records: 75_000, MissingSince: since}}
	if err := plausible(src, prevFrozen, next(75_000, 74_000, false)); err != nil {
		t.Fatalf("returning release: %v", err)
	}
	if err := plausible(src, prevFrozen, next(75_000, 1_000, false)); err == nil {
		t.Fatal("returning release with 1,000 of 75,000 records: accepted")
	}
	// Without per-release counts (before migration 0012): the totals.
	if err := plausible(src, store.FeedState{Gen: 1, Records: 150_000}, next(30_000, 30_000, false)); err == nil {
		t.Fatal("totals: accepted")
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

// hostOn creates an active host running a Debian release.
func (f *fixture) hostOn(t *testing.T, name, codename string) {
	t.Helper()
	ctx := context.Background()
	h := store.Host{ID: "id-" + name, Name: name, Address: name, Port: 22, User: "provenum", Mode: store.ModeSSHInstalled,
		KeyStatus: store.KeyPending, CreatedAt: f.now, UpdatedAt: f.now}
	if err := f.st.CreateHost(ctx, h, store.AuditEntry{Actor: "t", Action: "host.create"}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.Ingest(ctx, h.ID, func(store.Inventory) (*store.InventoryChanges, error) {
		return &store.InventoryChanges{Asset: store.Asset{HostID: h.ID, OSID: "debian", OSCodename: codename, FirstSeen: f.now, LastSeen: f.now}}, nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Frozen data is kept while an active host runs the release, and dropped
// once none has for 30 days (ADR 0011).
func TestFrozenReleaseRetention(t *testing.T) {
	f := newTrackerFixture(t)
	ctx := context.Background()
	full := trackerFixtureData(t)
	if err := f.syncTracker(t, false); err != nil {
		t.Fatal(err)
	}
	f.hostOn(t, "web-01", "trixie")
	data := withoutRelease(t, full, "trixie")
	// Each import needs a change of the data.
	resync := func(at time.Time) store.FeedState {
		t.Helper()
		data = append(data[:len(data):len(data)], ' ')
		f.srv.set(data)
		f.now = at.Add(-7 * time.Hour) // syncTracker adds 7h
		if err := f.syncTracker(t, false); err != nil {
			t.Fatal(err)
		}
		return f.tracker(t)
	}
	start := f.now.Add(7 * time.Hour)
	if _, frozen := resync(start).Frozen("trixie"); !frozen {
		t.Fatal("trixie not frozen")
	}
	// The host runs trixie for 40 days: kept, last used moves on.
	used := start.Add(40 * 24 * time.Hour)
	if tr := resync(used); !tr.ReleaseState["trixie"].LastUsed.Equal(used) {
		t.Fatalf("last used %v, want %v", tr.ReleaseState["trixie"].LastUsed, used)
	}

	// The host moves to bookworm.
	if _, err := f.st.ArchiveHost(ctx, "web-01", store.AuditEntry{At: used, Actor: "t", Action: "host.archive"}); err != nil {
		t.Fatal(err)
	}
	f.hostOn(t, "web-02", "bookworm")
	if tr := resync(used.Add(30*24*time.Hour - time.Minute)); !slices.Contains(tr.Releases, "trixie") {
		t.Fatalf("dropped before 30 days: %+v", tr)
	}
	tr := resync(used.Add(30 * 24 * time.Hour))
	if slices.Contains(tr.Releases, "trixie") || tr.Records != 8 {
		t.Fatalf("not dropped after 30 days: %+v", tr)
	}
	if rows, _ := f.st.DebianAdvisories(ctx, "trixie", []string{"linux"}); len(rows) != 0 {
		t.Fatalf("trixie rows kept: %+v", rows)
	}
	audit, err := f.st.ListAudit(ctx, 1)
	if err != nil || len(audit) != 1 || audit[0].Action != "feed.release-dropped" || audit[0].Actor != "provenum" ||
		!strings.Contains(audit[0].Detail, "trixie: no host has run it since "+used.Format(time.DateOnly)) {
		t.Fatalf("audit %+v %v", audit, err)
	}
}

// No host ever ran the release: dropped 30 days after it went missing.
func TestFrozenReleaseWithoutHosts(t *testing.T) {
	f := newTrackerFixture(t)
	if err := f.syncTracker(t, false); err != nil {
		t.Fatal(err)
	}
	data := withoutRelease(t, trackerFixtureData(t), "trixie")
	f.srv.set(data)
	if err := f.syncTracker(t, false); err != nil {
		t.Fatal(err)
	}
	since, _ := f.tracker(t).Frozen("trixie")
	f.srv.set(append(data, ' '))
	f.now = since.Add(30*24*time.Hour - 7*time.Hour)
	if err := f.syncTracker(t, false); err != nil {
		t.Fatal(err)
	}
	if tr := f.tracker(t); slices.Contains(tr.Releases, "trixie") {
		t.Fatalf("kept: %+v", tr)
	}
}

// A changed release selection is applied to the kept download when the
// server starts, without a new download.
func TestReselectAtStart(t *testing.T) {
	f := newTrackerFixture(t, "bookworm", "sid")
	ctx := context.Background()
	if err := f.syncTracker(t, false); err != nil {
		t.Fatal(err)
	}
	before := f.tracker(t)
	if !slices.Equal(before.Selected, []string{"bookworm", "sid"}) || !slices.Contains(before.Releases, "sid") {
		t.Fatalf("state %+v", before)
	}
	requests := len(f.srv.requests)

	restart := func(releases ...string) *Service {
		t.Helper()
		o := f.svc.o
		o.Overrides = nil
		if len(releases) > 0 {
			o.Overrides = map[string]Override{"debian-tracker": {Releases: releases}}
		}
		svc, err := New(ctx, f.st, f.svc.log, []Source{Defaults()[1]}, o)
		if err != nil {
			t.Fatal(err)
		}
		svc.reselect(ctx)
		return svc
	}
	restart("bookworm", "sid") // unchanged: nothing imported
	if tr := f.tracker(t); tr.Gen != before.Gen {
		t.Fatalf("re-imported without a change: %+v", tr)
	}
	restart("bookworm")
	tr := f.tracker(t)
	if tr.Gen != before.Gen+1 || strings.Join(tr.Releases, " ") != "bookworm" || !slices.Equal(tr.Selected, []string{"bookworm"}) ||
		!tr.LastSuccess.Equal(before.LastSuccess) || tr.SHA256 != before.SHA256 {
		t.Fatalf("after the restart: %+v", tr)
	}
	// Back to the releases the data selects: bookworm and trixie.
	restart()
	if tr := f.tracker(t); strings.Join(tr.Releases, " ") != "bookworm trixie" || tr.Selected != nil {
		t.Fatalf("default selection: %+v", tr)
	}
	if len(f.srv.requests) != requests {
		t.Fatal("reselect downloaded")
	}

	// A kept download that is not the current data is not used.
	if err := os.WriteFile(filepath.Join(f.dir, "debian-tracker.data"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	gen := f.tracker(t).Gen
	restart("bookworm")
	if tr := f.tracker(t); tr.Gen != gen {
		t.Fatalf("applied a changed kept download: %+v", tr)
	}
}

const epssFixture = "../../../testdata/feeds/epss/scores-excerpt.csv"

// The EPSS file is a gzip-compressed CSV (not only gzip in transfer).
func TestEPSSSync(t *testing.T) {
	f := newFixture(t, func(s *Source, _ *Options) {
		url := s.URL
		*s = Defaults()[3]
		s.URL = url
	})
	ctx := context.Background()
	data, err := os.ReadFile(epssFixture)
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(data)
	_ = zw.Close()
	f.srv.set(gz.Bytes())
	if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	states, _ := f.st.FeedStates(ctx)
	if st := states["epss"]; st.Gen != 1 || st.Records != 8 || st.DataVersion != "v2026.06.15" || st.DataDate != "2026-12-07" {
		t.Fatalf("state %+v", st)
	}
	got, err := f.st.EPSS(ctx, []string{"CVE-2021-4034", "CVE-2099-0001"})
	if err != nil || len(got) != 1 || got["CVE-2021-4034"].EPSS != 0.94921 {
		t.Fatalf("scores %+v %v", got, err)
	}

	// Truncated gzip data is rejected; the last good scores stay.
	f.srv.set(gz.Bytes()[:gz.Len()-10])
	f.now = f.now.Add(7 * time.Hour)
	if err := f.svc.Sync(ctx, nil, false, "test"); err == nil {
		t.Fatal("truncated file accepted")
	}
	if got, _ := f.st.EPSS(ctx, []string{"CVE-2021-4034"}); len(got) != 1 {
		t.Fatal("scores gone")
	}
}
