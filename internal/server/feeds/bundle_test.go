package feeds

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/feeds/bundle"
	"github.com/ropslabs/provenum/internal/server/store"
)

// bundleFixture is a server with the kev and debian-tracker sources; kev is
// served by the fixture's feed server.
func bundleFixture(t *testing.T, offline bool) *fixture {
	t.Helper()
	return newFixture(t, func(_ *Source, o *Options) { o.Offline = offline })
}

func (f *fixture) withTracker(t *testing.T) {
	t.Helper()
	tracker := Defaults()[1]
	tracker.URL = f.ts.URL + "/tracker.json"
	svc, err := New(context.Background(), f.st, f.svc.log, []Source{f.src, tracker}, f.svc.o)
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
}

func exportBundle(t *testing.T, f *fixture) ([]byte, bundle.Manifest) {
	t.Helper()
	var b bytes.Buffer
	m, err := f.svc.ExportBundle(context.Background(), &b)
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes(), m
}

func TestBundleRoundTrip(t *testing.T) {
	ctx := context.Background()
	src := bundleFixture(t, false)
	src.withTracker(t)
	src.srv.gzip = true
	if err := src.svc.Sync(ctx, []string{"kev"}, false, "test"); err != nil {
		t.Fatal(err)
	}
	exported := src.state(t)
	bundle, m := exportBundle(t, src)
	if len(m.Feeds) != 1 || m.Feeds[0].Name != "kev" || m.Feeds[0].Encoding != "gzip" || m.Feeds[0].SHA256 != exported.SHA256 ||
		!m.Feeds[0].Checked.Equal(exported.LastSuccess) || m.Feeds[0].Records != 4 {
		t.Fatalf("manifest feeds %+v", m.Feeds)
	}
	if len(m.Omitted) != 1 || m.Omitted[0].Name != "debian-tracker" || !strings.Contains(m.Omitted[0].Reason, "licence") {
		t.Fatalf("omitted %+v", m.Omitted)
	}
	if _, err := VerifyBundle(bytes.NewReader(bundle)); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// An offline server a day later.
	dst := bundleFixture(t, true)
	dst.withTracker(t)
	dst.now = src.now.Add(24 * time.Hour)
	res, err := dst.svc.ImportBundle(ctx, bytes.NewReader(bundle), false, "user:admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Feeds) != 1 || res.Feeds[0] != (BundleFeedResult{Name: "kev", Outcome: OutcomeUpdated, Records: 4}) || len(res.Omitted) != 1 {
		t.Fatalf("result %+v", res)
	}
	st := dst.state(t)
	// Freshness starts when the exporting server checked, not at the import.
	if st.Gen != 1 || st.SHA256 != exported.SHA256 || !st.LastSuccess.Equal(exported.LastSuccess) || !st.LastChange.Equal(dst.now) ||
		!st.SourceModified.Equal(exported.SourceModified) || st.Encoding != "gzip" {
		t.Fatalf("imported state %+v", st)
	}
	if got := dst.kev(t, "CVE-2024-1086"); len(got) != 1 {
		t.Fatal("imported data not readable")
	}
	sts, err := dst.svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sts[1].Source.Name != "debian-tracker" || sts[1].State != StateNoData || !strings.HasPrefix(sts[1].Note, "not in offline bundles: ") {
		t.Fatalf("tracker status %+v", sts[1])
	}
	if left, _ := filepath.Glob(filepath.Join(dst.dir, "*.bundle")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}

	// The importing server can pass the data on.
	again, m2 := exportBundle(t, dst)
	if len(m2.Feeds) != 1 || m2.Feeds[0].SHA256 != exported.SHA256 || !m2.Feeds[0].Checked.Equal(exported.LastSuccess) {
		t.Fatalf("re-export %+v", m2.Feeds)
	}
	// The same data again is unchanged.
	res, err = dst.svc.ImportBundle(ctx, bytes.NewReader(again), false, "user:admin")
	if err != nil || res.Feeds[0].Outcome != OutcomeUnchanged {
		t.Fatalf("second import %+v %v", res, err)
	}
}

func TestBundleRejectsOlderAndImplausibleData(t *testing.T) {
	ctx := context.Background()
	src := bundleFixture(t, false)
	src.srv.set(catalog(10))
	if err := src.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	older, _ := exportBundle(t, src)
	src.srv.set(catalog(11))
	src.srv.modified = "Sat, 05 Dec 2026 18:49:17 GMT"
	src.now = src.now.Add(7 * time.Hour)
	if err := src.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	newer, _ := exportBundle(t, src)
	src.srv.set(catalog(3))
	src.srv.modified = "Sun, 06 Dec 2026 18:49:17 GMT"
	if err := src.svc.Sync(ctx, nil, true, "test"); err != nil {
		t.Fatal(err)
	}
	shrunk, _ := exportBundle(t, src)

	dst := bundleFixture(t, true)
	dst.now = src.now
	if res, err := dst.svc.ImportBundle(ctx, bytes.NewReader(newer), false, "user:admin"); err != nil || res.Feeds[0].Outcome != OutcomeUpdated {
		t.Fatalf("newer: %+v %v", res, err)
	}
	res, err := dst.svc.ImportBundle(ctx, bytes.NewReader(older), false, "user:admin")
	if err != nil || res.Feeds[0].Outcome != OutcomeUnchanged || !strings.Contains(res.Feeds[0].Reason, "older than the current data") ||
		!strings.Contains(res.Feeds[0].Reason, "provenum feeds import --force") || res.Feeds[0].Error != "" {
		t.Fatalf("older: %+v %v", res, err)
	}
	if st := dst.state(t); st.Records != 11 || st.LastError != "" {
		t.Fatalf("after the older bundle: %+v", st)
	}
	res, err = dst.svc.ImportBundle(ctx, bytes.NewReader(shrunk), false, "user:admin")
	if err != nil || res.Feeds[0].Outcome != OutcomeFailed || !strings.Contains(res.Feeds[0].Error, "only 3 records") {
		t.Fatalf("shrunk: %+v %v", res, err)
	}
	res, err = dst.svc.ImportBundle(ctx, bytes.NewReader(shrunk), true, "user:admin")
	if err != nil || res.Feeds[0].Outcome != OutcomeUpdated || res.Feeds[0].Records != 3 {
		t.Fatalf("shrunk, forced: %+v %v", res, err)
	}
	if a, _ := dst.st.ListAudit(ctx, 1); len(a) != 1 || a[0].Action != "feed.force-import" || a[0].Actor != "user:admin" {
		t.Fatalf("audit %+v", a)
	}
}

func TestBundleRefusesFeeds(t *testing.T) {
	src := bundleFixture(t, false)
	if err := src.svc.Sync(context.Background(), nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	good, _ := exportBundle(t, src)
	for _, tc := range []struct {
		name string
		mod  func(*bundle.Manifest)
		err  string
	}{
		{"unknown feed", func(m *bundle.Manifest) { m.Feeds[0].Name, m.Feeds[0].File = "nope", bundle.FileName("nope") }, `unknown feed "nope"`},
		{"tracker data", func(m *bundle.Manifest) {
			m.Feeds[0].Name, m.Feeds[0].File = "debian-tracker", bundle.FileName("debian-tracker")
		}, "must not be in a bundle"},
		{"too large", func(m *bundle.Manifest) { m.Feeds[0].Size = 9 * mib }, "size limit exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Rewrite the good bundle's manifest; the check refuses it before any data is read.
			m, files, err := bundle.Read(bytes.NewReader(good), t.TempDir(), nil)
			if err != nil {
				t.Fatal(err)
			}
			bundle.Remove(files)
			tc.mod(&m)
			var b bytes.Buffer
			_ = bundle.Write(&b, m, func(f bundle.Feed) (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(make([]byte, f.Size))), nil
			})
			dst := bundleFixture(t, true)
			dst.withTracker(t)
			_, err = dst.svc.ImportBundle(t.Context(), bytes.NewReader(b.Bytes()), false, "user:admin")
			if !errors.Is(err, ErrBundle) || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err %v, want %q", err, tc.err)
			}
			if st := dst.state(t); st.Gen != 0 {
				t.Fatalf("state changed: %+v", st)
			}
			if left, _ := filepath.Glob(filepath.Join(dst.dir, "*")); len(left) != 0 {
				t.Errorf("files left: %v", left)
			}
		})
	}
}

func TestExportNothing(t *testing.T) {
	f := bundleFixture(t, true)
	var b bytes.Buffer
	if _, err := f.svc.ExportBundle(context.Background(), &b); !errors.Is(err, ErrNothingToExport) || b.Len() != 0 {
		t.Fatalf("err %v, %d bytes written", err, b.Len())
	}
	// A kept download that no longer matches the current data is left out.
	f = bundleFixture(t, false)
	if err := f.svc.Sync(context.Background(), nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "kev.data"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := f.svc.ExportBundle(context.Background(), &b)
	if !errors.Is(err, ErrNothingToExport) || len(m.Omitted) != 1 || !strings.Contains(m.Omitted[0].Reason, "does not match") {
		t.Fatalf("%+v %v", m, err)
	}
}

// endoflife.date sends no Last-Modified and its data gives no date (checked
// 2026-12-21). Seen 2026-12-13: a bundle checked 17 h earlier replaced the
// server's data checked 5 min before. Without a date from the source, the
// data last confirmed current at the source is the newer.
func TestBundleKeepsNewerDataWithoutSourceDate(t *testing.T) {
	ctx := context.Background()
	data, err := os.ReadFile(eolFixture)
	if err != nil {
		t.Fatal(err)
	}
	newEOL := func(t *testing.T) *fixture {
		t.Helper()
		f := newFixture(t, func(s *Source, _ *Options) {
			url := s.URL
			*s = Defaults()[2]
			s.URL = url
		})
		f.srv.noModified = true
		return f
	}
	bookworm := func(t *testing.T, f *fixture) string {
		t.Helper()
		rows, err := f.st.EOLReleases(ctx, "debian")
		if err != nil || len(rows) < 2 || rows[1].Release != "12" {
			t.Fatalf("debian rows %+v %v", rows, err)
		}
		return rows[1].EOLFrom
	}

	src := newEOL(t)
	src.srv.set(data)
	if err := src.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	older, m := exportBundle(t, src)
	if !m.Feeds[0].SourceModified.IsZero() {
		t.Fatalf("source date %s", m.Feeds[0].SourceModified)
	}

	// Online, 17 h later, with changed data.
	dst := newEOL(t)
	dst.srv.set(bytes.Replace(data, []byte(`"2028-06-30"`), []byte(`"2028-07-01"`), 1))
	dst.now = src.now.Add(17 * time.Hour)
	if err := dst.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	current := dst.feed(t, EOLFeed)
	dst.now = dst.now.Add(5 * time.Minute)
	res, err := dst.svc.ImportBundle(ctx, bytes.NewReader(older), false, "user:admin")
	if err != nil || res.Feeds[0].Outcome != OutcomeUnchanged || !strings.Contains(res.Feeds[0].Reason, "older than the current data") {
		t.Fatalf("older bundle: %+v %v", res, err)
	}
	if st := dst.feed(t, EOLFeed); st.SHA256 != current.SHA256 || !st.LastSuccess.Equal(current.LastSuccess) || bookworm(t, dst) != "2028-07-01" {
		t.Fatalf("after the older bundle: %+v, bookworm %s", st, bookworm(t, dst))
	}

	// A bundle checked after the server's last check is newer: an offline
	// server keeps taking bundles.
	src.now = dst.now.Add(time.Hour)
	src.srv.set(bytes.Replace(data, []byte(`"2028-06-30"`), []byte(`"2028-07-02"`), 1))
	if err := src.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	newer, _ := exportBundle(t, src)
	dst.now = src.now.Add(time.Minute)
	res, err = dst.svc.ImportBundle(ctx, bytes.NewReader(newer), false, "user:admin")
	if err != nil || res.Feeds[0].Outcome != OutcomeUpdated || bookworm(t, dst) != "2028-07-02" {
		t.Fatalf("newer bundle: %+v %v, bookworm %s", res, err, bookworm(t, dst))
	}
}

// kevCatalog is catalog(n) with the catalog's version and release time.
func kevCatalog(n int, released string) []byte {
	var c map[string]any
	_ = json.Unmarshal(catalog(n), &c)
	c["catalogVersion"] = strings.ReplaceAll(released[:len(time.DateOnly)], "-", ".")
	c["dateReleased"] = released
	b, _ := json.Marshal(c)
	return b
}

// KEV from cisa.gov comes with a Last-Modified, from CISA's GitHub
// repository (the planned fallback, raw.githubusercontent.com) without one
// (both checked 2026-12-21); both give the catalog's dateReleased. A bundle
// checked later can hold an older catalog: the repository lagged 53 min to
// 12 h behind cisa.gov (ROADMAP). Replacing the newer catalog could hide a
// CVE just added.
func TestBundleKeepsNewerKEVWithoutLastModified(t *testing.T) {
	const (
		older = "2026-12-17T19:12:40.1234Z"
		newer = "2026-12-18T19:46:51.5617Z"
	)
	for _, tc := range []struct {
		name                string
		currentLM, bundleLM bool
		bundle              string
		want                string
	}{
		{"current from cisa.gov, older bundle from the fallback", true, false, older, OutcomeUnchanged},
		{"current from the fallback, older bundle from cisa.gov", false, true, older, OutcomeUnchanged},
		{"newer bundle from the fallback", true, false, "2026-12-19T18:00:00.5Z", OutcomeUpdated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dst := bundleFixture(t, false)
			dst.srv.noModified = !tc.currentLM
			dst.srv.modified = "Fri, 18 Dec 2026 19:46:52 GMT"
			dst.srv.set(kevCatalog(11, newer))
			dst.now = time.Date(2026, 12, 18, 20, 0, 0, 0, time.UTC)
			if err := dst.svc.Sync(ctx, nil, false, "test"); err != nil {
				t.Fatal(err)
			}
			current := dst.state(t)

			// Checked an hour after the server's own check.
			src := bundleFixture(t, false)
			src.srv.noModified = !tc.bundleLM
			src.srv.modified = "Thu, 17 Dec 2026 19:12:41 GMT"
			src.srv.set(kevCatalog(11, tc.bundle))
			src.now = dst.now.Add(time.Hour)
			if err := src.svc.Sync(ctx, nil, false, "test"); err != nil {
				t.Fatal(err)
			}
			b, _ := exportBundle(t, src)

			dst.now = src.now.Add(time.Minute)
			res, err := dst.svc.ImportBundle(ctx, bytes.NewReader(b), false, "user:admin")
			if err != nil || res.Feeds[0].Outcome != tc.want {
				t.Fatalf("import: %+v %v", res, err)
			}
			st := dst.state(t)
			if tc.want == OutcomeUnchanged {
				if !strings.Contains(res.Feeds[0].Reason, "older than the current data") || st.SHA256 != current.SHA256 {
					t.Fatalf("older catalog: %+v, state %+v", res, st)
				}
				return
			}
			if st.SHA256 == current.SHA256 {
				t.Fatalf("newer catalog not imported: %+v", st)
			}
		})
	}
}

// Imported data replaces the current data only when the best evidence both
// have shows it is not older.
func TestNotOlder(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.DateTime, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	cur := store.FeedState{Gen: 3, DataDate: "2026-12-18T19:46:51.5617Z", SourceModified: at("2026-12-18 19:46:52"),
		LastSuccess: at("2026-12-21 10:00:00")}
	for _, tc := range []struct {
		name      string
		prev      store.FeedState
		next      store.FeedState
		wantError string
	}{
		{"no current data", store.FeedState{}, store.FeedState{LastSuccess: at("2026-12-01 00:00:00")}, ""},
		{"older data date", cur, store.FeedState{DataDate: "2026-12-17T19:12:40Z", SourceModified: at("2026-12-19 00:00:00"),
			LastSuccess: at("2026-12-21 11:00:00")}, "dated 2026-12-17 19:12:40 UTC, older than the current data dated 2026-12-18 19:46:51 UTC"},
		{"same data date", cur, store.FeedState{DataDate: cur.DataDate, LastSuccess: at("2026-12-20 00:00:00")}, ""},
		{"older score date", store.FeedState{Gen: 1, DataDate: "2026-12-21"}, store.FeedState{DataDate: "2026-12-20"},
			"dated 2026-12-20, older than the current data dated 2026-12-21"},
		{"data date on one side: Last-Modified", cur, store.FeedState{SourceModified: at("2026-12-17 19:12:41"),
			LastSuccess: at("2026-12-21 11:00:00")}, "from 2026-12-17 19:12:41 UTC, older than the current data from 2026-12-18 19:46:52 UTC"},
		{"invalid data date: Last-Modified", cur, store.FeedState{DataDate: "yesterday", SourceModified: at("2026-12-19 00:00:00")}, ""},
		{"no source date: checked earlier", cur, store.FeedState{LastSuccess: at("2026-12-20 17:00:00")},
			"confirmed at the source on 2026-12-20 17:00:00 UTC, so it is older than the current data, confirmed on 2026-12-21 10:00:00 UTC"},
		{"no source date: checked later", cur, store.FeedState{LastSuccess: at("2026-12-21 10:00:01")}, ""},
		{"Last-Modified on one side: checked earlier", store.FeedState{Gen: 1, LastSuccess: at("2026-12-21 10:00:00")},
			store.FeedState{SourceModified: at("2026-12-21 09:00:00"), LastSuccess: at("2026-12-21 09:30:00")}, "older than the current data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := notOlder(tc.prev, tc.next)
			switch {
			case tc.wantError == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case tc.wantError != "" && (err == nil || !strings.Contains(err.Error(), tc.wantError)):
				t.Fatalf("got %v, want %q", err, tc.wantError)
			}
		})
	}
}

// A bundle older than the current data is not a feed error: the import names
// the reason for the feed, which stays unchanged, and the feed's status keeps
// what it had, a real error from before included.
func TestBundleOlderIsNotAFeedError(t *testing.T) {
	ctx := context.Background()
	src := bundleFixture(t, false)
	if err := src.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	older, _ := exportBundle(t, src)

	for _, failedBefore := range []bool{false, true} {
		dst := bundleFixture(t, false)
		dst.srv.set(catalog(4))
		dst.srv.modified = "Sat, 05 Dec 2026 18:49:17 GMT"
		if err := dst.svc.Sync(ctx, nil, false, "test"); err != nil {
			t.Fatal(err)
		}
		if failedBefore {
			dst.now = dst.now.Add(7 * time.Hour)
			dst.srv.status = http.StatusForbidden
			_ = dst.svc.Sync(ctx, nil, false, "test")
		}
		before := dst.state(t)
		dst.now = dst.now.Add(time.Minute)
		res, err := dst.svc.ImportBundle(ctx, bytes.NewReader(older), false, "user:admin")
		if err != nil || len(res.Feeds) != 1 || res.Feeds[0].Outcome != OutcomeUnchanged || res.Feeds[0].Error != "" ||
			!strings.HasPrefix(res.Feeds[0].Reason, "current data newer: the data is from 2026-12-04 18:49:17 UTC, older than the current data") {
			t.Fatalf("failed before %v: %+v %v", failedBefore, res.Feeds, err)
		}
		st := dst.state(t)
		if st.SHA256 != before.SHA256 || st.LastError != before.LastError || !st.LastAttempt.Equal(before.LastAttempt) {
			t.Fatalf("failed before %v: state %+v, before %+v", failedBefore, st, before)
		}
		sts, err := dst.svc.Status(ctx)
		if err != nil || sts[0].Failing() != failedBefore {
			t.Fatalf("failed before %v: status %+v %v", failedBefore, sts, err)
		}
	}
}
