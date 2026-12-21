package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

const kevFixture = "../../../testdata/feeds/kev/catalog-excerpt.json"

// catalog builds a KEV catalog with n entries.
func catalog(n int) []byte {
	type e struct {
		CVE       string `json:"cveID"`
		DateAdded string `json:"dateAdded"`
		Ransom    string `json:"knownRansomwareCampaignUse"`
	}
	c := struct {
		Count int `json:"count"`
		V     []e `json:"vulnerabilities"`
	}{Count: n}
	for i := range n {
		c.V = append(c.V, e{fmt.Sprintf("CVE-2024-%04d", i+1), "2024-01-02", "Unknown"})
	}
	b, _ := json.Marshal(c)
	return b
}

// feedServer serves body with an ETag and answers conditional requests.
type feedServer struct {
	mu       sync.Mutex
	body     []byte
	gzip     bool // Content-Encoding: gzip
	status   int
	noETag   bool
	modified string // Last-Modified; default Fri, 04 Dec 2026 18:49:17 GMT
	// noModified sends no Last-Modified, as endoflife.date,
	// debian-security-support and raw.githubusercontent.com do.
	noModified bool
	requests   []*http.Request
}

func (f *feedServer) set(body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.body = body
}

func (f *feedServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r)
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256(f.body))
	if !f.noETag {
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	modified := f.modified
	if modified == "" {
		modified = "Fri, 04 Dec 2026 18:49:17 GMT"
	}
	if !f.noModified {
		w.Header().Set("Last-Modified", modified)
	}
	body := f.body
	if f.gzip {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		_, _ = zw.Write(body)
		_ = zw.Close()
		body = b.Bytes()
		w.Header().Set("Content-Encoding", "gzip")
	}
	_, _ = w.Write(body)
}

func (f *feedServer) last() *http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[len(f.requests)-1]
}

type fixture struct {
	st  *store.SQLite
	srv *feedServer
	ts  *httptest.Server
	svc *Service
	src Source
	now time.Time
	dir string
}

func newFixture(t *testing.T, mod func(*Source, *Options)) *fixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "provenum.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &fixture{st: st, srv: &feedServer{}, now: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC), dir: t.TempDir()}
	b, err := os.ReadFile(kevFixture)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.set(b)
	f.ts = httptest.NewTLSServer(f.srv)
	t.Cleanup(f.ts.Close)
	f.src = Defaults()[0]
	f.src.URL = f.ts.URL + "/kev.json"
	o := Options{Dir: f.dir, Version: "1.2.3", HTTPClient: f.ts.Client(), Now: func() time.Time { return f.now }}
	if mod != nil {
		mod(&f.src, &o)
	}
	f.svc, err = New(ctx, st, slog.New(slog.NewTextHandler(io.Discard, nil)), []Source{f.src}, o)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) state(t *testing.T) store.FeedState {
	t.Helper()
	return f.feed(t, "kev")
}

func (f *fixture) feed(t *testing.T, name string) store.FeedState {
	t.Helper()
	states, err := f.st.FeedStates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return states[name]
}

func (f *fixture) kev(t *testing.T, cves ...string) map[string]store.KEVEntry {
	t.Helper()
	got, err := f.st.KEV(context.Background(), cves)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestSyncImportsAndKeepsDownload(t *testing.T) {
	f := newFixture(t, nil)
	if err := f.svc.Sync(context.Background(), nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	st := f.state(t)
	if st.Gen != 1 || st.Records != 4 || st.Dropped != 0 || st.LastError != "" || !st.LastSuccess.Equal(f.now) ||
		st.SourceModified.IsZero() || st.SHA256 == "" || st.ETag == "" {
		t.Fatalf("state %+v", st)
	}
	if got := f.kev(t, "CVE-2024-1086", "CVE-2099-0001"); len(got) != 1 || !got["CVE-2024-1086"].Ransomware {
		t.Fatalf("KEV lookup %+v", got)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "kev.data")); err != nil {
		t.Fatalf("last good download not kept: %v", err)
	}
	if ua := f.srv.last().Header.Get("User-Agent"); ua != "provenum/1.2.3 (+https://github.com/ropslabs/provenum)" {
		t.Errorf("User-Agent %q", ua)
	}
	if left, _ := filepath.Glob(filepath.Join(f.dir, "*.download")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

func TestSyncUnchanged(t *testing.T) {
	for _, noETag := range []bool{false, true} {
		t.Run(fmt.Sprintf("noETag=%v", noETag), func(t *testing.T) {
			f := newFixture(t, nil)
			f.srv.noETag = noETag
			ctx := context.Background()
			if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
				t.Fatal(err)
			}
			f.now = f.now.Add(7 * time.Hour)
			if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
				t.Fatal(err)
			}
			st := f.state(t)
			if st.Gen != 1 || !st.LastSuccess.Equal(f.now) || st.LastChange.Equal(f.now) {
				t.Fatalf("unchanged feed: %+v", st)
			}
			if !noETag && f.srv.last().Header.Get("If-None-Match") == "" {
				t.Error("no conditional request")
			}
			if left, _ := filepath.Glob(filepath.Join(f.dir, "*.download")); len(left) != 0 {
				t.Errorf("temporary files left: %v", left)
			}
		})
	}
}

func TestSyncKeepsLastGoodData(t *testing.T) {
	big := catalog(10)
	for _, tc := range []struct {
		name  string
		setup func(*fixture)
		err   string
	}{
		{"HTTP error", func(f *fixture) { f.srv.status = http.StatusBadGateway }, "HTTP 502"},
		{"truncated catalog", func(f *fixture) { f.srv.set(big[:len(big)-40]) }, "import"},
		{"count does not match", func(f *fixture) {
			f.srv.set(bytes.Replace(big, []byte(`"count":10`), []byte(`"count":11`), 1))
		}, "says 11 entries"},
		{"shrunk by more than half", func(f *fixture) { f.srv.set(catalog(4)) }, "only 4 records, 10 in the last good import"},
		{"no records", func(f *fixture) { f.srv.set([]byte(`{"vulnerabilities":[]}`)) }, "no valid records"},
		{"mostly invalid", func(f *fixture) {
			f.srv.set([]byte(`{"vulnerabilities":[{"cveID":"CVE-2024-0001","dateAdded":"2024-01-02"},{"cveID":"x"},{"cveID":"y"}]}`))
		}, "more than half of the records are invalid"},
		{"download too large", func(f *fixture) { f.srv.set(append(catalog(10), bytes.Repeat([]byte(" "), 9*mib)...)) }, "size limit exceeded"},
		{"decompressed too large", func(f *fixture) {
			f.srv.gzip = true
			f.srv.set(append(catalog(10), bytes.Repeat([]byte(" "), 9*mib)...))
		}, "size: size limit exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil)
			f.srv.set(big)
			ctx := context.Background()
			if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
				t.Fatal(err)
			}
			good := f.state(t)
			tc.setup(f)
			f.now = f.now.Add(7 * time.Hour)
			err := f.svc.Sync(ctx, nil, false, "test")
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err %v, want %q", err, tc.err)
			}
			st := f.state(t)
			if st.Gen != good.Gen || st.Records != 10 || st.SHA256 != good.SHA256 || !st.LastSuccess.Equal(good.LastSuccess) {
				t.Fatalf("last good data replaced: %+v", st)
			}
			if !st.LastErrorAt.Equal(f.now) || !strings.Contains(st.LastError, tc.err) {
				t.Errorf("error not recorded: %q at %v", st.LastError, st.LastErrorAt)
			}
			if got := f.kev(t, "CVE-2024-0010"); len(got) != 1 {
				t.Error("current data no longer readable")
			}
			// Rows of a rejected generation are removed right away.
			if n, err := f.st.PruneFeed(ctx, "kev"); err != nil || n != 0 {
				t.Errorf("%d rows of the rejected import left (%v)", n, err)
			}
			if left, _ := filepath.Glob(filepath.Join(f.dir, "*.download")); len(left) != 0 {
				t.Errorf("temporary files left: %v", left)
			}
		})
	}
}

func TestForceAcceptsShrinkOnly(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.set(catalog(10))
	ctx := context.Background()
	if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	f.srv.set(catalog(3))
	if err := f.svc.Sync(ctx, []string{"kev"}, true, "user:admin"); err != nil {
		t.Fatal(err)
	}
	if st := f.state(t); st.Gen != 2 || st.Records != 3 {
		t.Fatalf("forced import not current: %+v", st)
	}
	audit, err := f.st.ListAudit(ctx, 1)
	if err != nil || len(audit) != 1 || audit[0].Action != "feed.force-import" || audit[0].Actor != "user:admin" ||
		!strings.Contains(audit[0].Detail, "only 3 records") {
		t.Fatalf("audit %+v %v", audit, err)
	}
	// Malformed data is never forced.
	f.srv.set([]byte(`{"vulnerabilities":[`))
	if err := f.svc.Sync(ctx, []string{"kev"}, true, "user:admin"); err == nil {
		t.Fatal("malformed data accepted with force")
	}
}

// Changed reports accepted imports only: the matcher recomputes findings
// after it, and a rejected or unchanged import must leave them as they are.
func TestChangedOnlyAfterAcceptedImport(t *testing.T) {
	var mu sync.Mutex
	var changed []string
	f := newFixture(t, func(_ *Source, o *Options) {
		o.Changed = func(feed string) { mu.Lock(); changed = append(changed, feed); mu.Unlock() }
	})
	calls := func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(changed) }
	ctx := context.Background()
	f.srv.set(catalog(10))
	if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	if got := calls(); !slices.Equal(got, []string{"kev"}) {
		t.Fatalf("after the first import: %q", got)
	}
	if err := f.svc.Sync(ctx, nil, false, "test"); err != nil { // the same data
		t.Fatal(err)
	}
	f.srv.set(catalog(3))
	if err := f.svc.Sync(ctx, nil, false, "test"); err == nil {
		t.Fatal("shrink accepted")
	}
	if got := calls(); len(got) != 1 {
		t.Fatalf("after unchanged and rejected imports: %q", got)
	}
	if err := f.svc.Sync(ctx, []string{"kev"}, true, "user:admin"); err != nil {
		t.Fatal(err)
	}
	if got := calls(); !slices.Equal(got, []string{"kev", "kev"}) {
		t.Fatalf("after a forced import: %q", got)
	}
}

func TestRedirects(t *testing.T) {
	f := newFixture(t, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/plain", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+"/kev.json", http.StatusFound)
	})
	hops := 0
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		hops++
		http.Redirect(w, r, "/loop", http.StatusFound)
	})
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/kev.json", http.StatusFound) })
	mux.Handle("/kev.json", f.srv)
	f.ts.Config.Handler = mux

	for _, tc := range []struct{ path, err string }{
		{"/plain", "https only"},
		{"/loop", "more than 5 redirects"},
		{"/ok", ""},
	} {
		src := f.src
		src.URL = f.ts.URL + tc.path
		svc, err := New(context.Background(), f.st, f.svc.log, []Source{src}, f.svc.o)
		if err != nil {
			t.Fatal(err)
		}
		err = svc.Sync(context.Background(), nil, false, "test")
		if tc.err == "" && err != nil {
			t.Errorf("%s: %v", tc.path, err)
		}
		if tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: err %v, want %q", tc.path, err, tc.err)
		}
	}
	if hops != maxRedirects {
		t.Errorf("followed %d redirects, want %d", hops, maxRedirects)
	}
}

func TestNewValidates(t *testing.T) {
	src := Defaults()[0]
	for _, tc := range []struct {
		name string
		mod  func(*Source, *Options)
		err  string
	}{
		{"plain http", func(s *Source, _ *Options) { s.URL = "http://example.org/x" }, "must be https"},
		{"unknown override", func(_ *Source, o *Options) { o.Overrides = map[string]Override{"nope": {}} }, "unknown feed"},
		{"short interval", func(_ *Source, o *Options) { o.Overrides = map[string]Override{"kev": {Interval: time.Minute}} }, "at least 10m"},
		{"no dir", func(_ *Source, o *Options) { o.Dir = "" }, "no directory"},
		{"no attribution", func(s *Source, _ *Options) { s.Attribution = "" }, "attribution"},
		{"releases for a feed without", func(_ *Source, o *Options) {
			o.Overrides = map[string]Override{"kev": {Releases: []string{"bookworm"}}}
		}, "has no distribution releases"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := src
			o := Options{Dir: t.TempDir()}
			tc.mod(&s, &o)
			_, err := New(context.Background(), nil, slog.Default(), []Source{s}, o)
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err %v, want %q", err, tc.err)
			}
		})
	}
}

func TestOverridesApply(t *testing.T) {
	svc, err := New(context.Background(), nil, slog.Default(), Defaults(), Options{Dir: t.TempDir(),
		Overrides: map[string]Override{"kev": {Interval: time.Hour, MaxDownload: 1, MaxSize: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	if s := svc.Sources()[0]; s.Interval != time.Hour || s.MaxDownload != 1 || s.MaxSize != 2 {
		t.Fatalf("source %+v", s)
	}
}

func TestUserAgent(t *testing.T) {
	if got := UserAgent("1.0", "ops@example.org"); got != "provenum/1.0 (+https://github.com/ropslabs/provenum; contact: ops@example.org)" {
		t.Error(got)
	}
	if got := UserAgent("", ""); got != "provenum/dev (+https://github.com/ropslabs/provenum)" {
		t.Error(got)
	}
}

func TestDue(t *testing.T) {
	src := Source{Interval: 6 * time.Hour}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		st   store.FeedState
		want bool
	}{
		{"never fetched", store.FeedState{}, true},
		{"no data, failed a minute ago", store.FeedState{LastAttempt: now.Add(-time.Minute)}, false},
		{"no data, failed 15 minutes ago", store.FeedState{LastAttempt: now.Add(-15 * time.Minute)}, true},
		{"fresh", store.FeedState{Gen: 1, LastAttempt: now.Add(-time.Hour), LastSuccess: now.Add(-time.Hour)}, false},
		{"interval passed", store.FeedState{Gen: 1, LastAttempt: now.Add(-6 * time.Hour), LastSuccess: now.Add(-6 * time.Hour)}, true},
		{"interval passed, failed recently", store.FeedState{Gen: 1, LastAttempt: now.Add(-5 * time.Minute), LastSuccess: now.Add(-7 * time.Hour)}, false},
		{"attempt in the future", store.FeedState{Gen: 1, LastAttempt: now.Add(24 * time.Hour), LastSuccess: now.Add(24 * time.Hour)}, true},
		{"no data, attempt in the future", store.FeedState{LastAttempt: now.Add(24 * time.Hour)}, true},
		{"success in the future, failed a minute ago", store.FeedState{Gen: 1, LastAttempt: now.Add(-time.Minute), LastSuccess: now.Add(24 * time.Hour)}, false},
		{"success in the future, failed 15 minutes ago", store.FeedState{Gen: 1, LastAttempt: now.Add(-15 * time.Minute), LastSuccess: now.Add(24 * time.Hour)}, true},
	} {
		if got := due(src, tc.st, now); got != tc.want {
			t.Errorf("%s: due %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestStatus(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	st, err := f.svc.Status(ctx)
	if err != nil || len(st) != 1 || st[0].State != StateNoData || st[0].Name != "kev" {
		t.Fatalf("status %+v %v", st, err)
	}
	if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	if st, _ = f.svc.Status(ctx); st[0].State != StateOK || st[0].Failing() {
		t.Fatalf("status %+v", st[0])
	}
	f.now = f.now.Add(49 * time.Hour)
	f.srv.status = http.StatusServiceUnavailable
	_ = f.svc.Sync(ctx, nil, false, "test")
	if st, _ = f.svc.Status(ctx); st[0].State != StateStale || !st[0].Failing() || st[0].Records != 4 {
		t.Fatalf("status %+v", st[0])
	}
}

func TestOffline(t *testing.T) {
	f := newFixture(t, func(_ *Source, o *Options) { o.Offline = true })
	if _, err := f.svc.Start(nil, false, "test"); !errors.Is(err, ErrOffline) {
		t.Fatalf("Start: %v", err)
	}
	if err := f.svc.Sync(context.Background(), nil, false, "test"); !errors.Is(err, ErrOffline) {
		t.Fatalf("Sync: %v", err)
	}
}

func TestStart(t *testing.T) {
	f := newFixture(t, nil)
	if _, err := f.svc.Start([]string{"nope"}, false, "test"); !errors.Is(err, ErrUnknownFeed) {
		t.Fatalf("unknown feed: %v", err)
	}
	started, err := f.svc.Start(nil, false, "test")
	if err != nil || len(started) != 1 {
		t.Fatalf("started %v %v", started, err)
	}
	f.svc.Wait()
	if st := f.state(t); st.Gen != 1 {
		t.Fatalf("state %+v", st)
	}
}

func TestCapReader(t *testing.T) {
	for _, tc := range []struct {
		n, max int
		ok     bool
	}{{10, 10, true}, {11, 10, false}, {0, 0, true}, {1, 0, false}} {
		_, err := io.ReadAll(capReader(bytes.NewReader(make([]byte, tc.n)), int64(tc.max), "x"))
		if (err == nil) != tc.ok {
			t.Errorf("%d bytes, limit %d: %v", tc.n, tc.max, err)
		}
	}
}

const trackerFixture = "../../../testdata/feeds/debian-tracker/tracker-synthetic.json"

// withoutRelease removes one release from a tracker export.
func withoutRelease(t *testing.T, data []byte, release string) []byte {
	t.Helper()
	var exp map[string]map[string]map[string]any
	if err := json.Unmarshal(data, &exp); err != nil {
		t.Fatal(err)
	}
	for _, advisories := range exp {
		for _, e := range advisories {
			if rels, ok := e["releases"].(map[string]any); ok {
				delete(rels, release)
			}
		}
	}
	b, err := json.Marshal(exp)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func trackerFixtureData(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(trackerFixture)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func newTrackerFixture(t *testing.T, releases ...string) *fixture {
	t.Helper()
	f := newFixture(t, func(s *Source, o *Options) {
		url := s.URL
		*s = Defaults()[1]
		s.URL = url
		if len(releases) > 0 {
			o.Overrides = map[string]Override{"debian-tracker": {Releases: releases}}
		}
	})
	f.srv.gzip = true
	f.srv.set(trackerFixtureData(t))
	return f
}

func (f *fixture) sync(t *testing.T, force bool) error {
	t.Helper()
	f.now = f.now.Add(7 * time.Hour)
	var names []string
	if force {
		names = []string{"debian-tracker"}
	}
	return f.svc.Sync(context.Background(), names, force, "user:admin")
}

func (f *fixture) tracker(t *testing.T) store.FeedState {
	t.Helper()
	st, err := f.st.FeedStates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st["debian-tracker"]
}

// Without configured releases, the releases with security support are
// imported: bookworm and trixie, not forky and sid.
func TestDebianTrackerSync(t *testing.T) {
	f := newTrackerFixture(t)
	ctx := context.Background()
	data := trackerFixtureData(t)
	if err := f.sync(t, false); err != nil {
		t.Fatal(err)
	}
	if tr := f.tracker(t); tr.Gen != 1 || tr.Records != 15 || tr.Dropped != 0 || strings.Join(tr.Releases, " ") != "bookworm trixie" || tr.Encoding != "gzip" {
		t.Fatalf("state %+v", tr)
	}
	rows, err := f.st.DebianAdvisories(ctx, "bookworm", []string{"adduser", "openssl"})
	if err != nil || len(rows) != 3 || rows[0].Advisory != "TEMP-0000000-0A1B2C" {
		t.Fatalf("bookworm rows %+v %v", rows, err)
	}
	if rows, _ := f.st.DebianAdvisories(ctx, "sid", []string{"linux"}); len(rows) != 0 {
		t.Fatalf("sid imported: %+v", rows)
	}

	// Changes in releases that are not imported do not matter.
	f.srv.set(withoutRelease(t, data, "sid"))
	if err := f.sync(t, false); err != nil {
		t.Fatal(err)
	}
	if tr := f.tracker(t); tr.Gen != 2 || tr.Records != 15 {
		t.Fatalf("state %+v", tr)
	}

	// A release that leaves the feed (or security support) does not block
	// the others: its last good rows are kept, frozen (ADR 0011). Its
	// findings never close as advisory_removed (ADR 0010).
	f.srv.set(withoutRelease(t, data, "trixie"))
	if err := f.sync(t, false); err != nil {
		t.Fatalf("missing release: %v", err)
	}
	tr := f.tracker(t)
	if since, frozen := tr.Frozen("trixie"); tr.Gen != 3 || tr.Records != 15 || strings.Join(tr.Releases, " ") != "bookworm trixie" ||
		!frozen || !since.Equal(f.now) || tr.ReleaseState["trixie"].Records != 7 || tr.ReleaseState["bookworm"].Records != 8 {
		t.Fatalf("state %+v", tr)
	}
	if rows, _ := f.st.DebianAdvisories(ctx, "trixie", []string{"linux"}); len(rows) != 2 {
		t.Fatalf("trixie data gone: %+v", rows)
	}
}

// Configured releases are imported whether or not they have security
// support, and only they count for the missing-release rule.
func TestDebianTrackerConfiguredReleases(t *testing.T) {
	f := newTrackerFixture(t, "sid", "bookworm")
	data := trackerFixtureData(t)
	if err := f.sync(t, false); err != nil {
		t.Fatal(err)
	}
	if tr := f.tracker(t); tr.Records != 15 || strings.Join(tr.Releases, " ") != "bookworm sid" {
		t.Fatalf("state %+v", tr)
	}
	f.srv.set(withoutRelease(t, data, "trixie"))
	if err := f.sync(t, false); err != nil {
		t.Fatalf("an unselected release left: %v", err)
	}
	f.srv.set(withoutRelease(t, data, "sid"))
	if err := f.sync(t, false); err != nil {
		t.Fatalf("a selected release left: %v", err)
	}
	if _, frozen := f.tracker(t).Frozen("sid"); !frozen {
		t.Fatalf("sid not kept: %+v", f.tracker(t))
	}

	// The operator no longer selects sid: its frozen data is dropped.
	o := f.svc.o
	o.Overrides = map[string]Override{"debian-tracker": {Releases: []string{"bookworm"}}}
	svc, err := New(context.Background(), f.st, f.svc.log, []Source{f.src}, o)
	if err != nil {
		t.Fatal(err)
	}
	// It is dropped with the next change of the data.
	f.srv.set(append(withoutRelease(t, data, "sid"), ' '))
	f.now = f.now.Add(7 * time.Hour)
	if err := svc.Sync(context.Background(), nil, false, "test"); err != nil {
		t.Fatalf("after the configuration change: %v", err)
	}
	if tr := f.tracker(t); tr.Records != 8 || strings.Join(tr.Releases, " ") != "bookworm" {
		t.Fatalf("state %+v", tr)
	}
}

// TestFailingInSameSecond: times are stored in whole seconds, so a failed
// attempt in the same second as the last success has the same time. It
// must still show as failing (TestFeedsListAndSync was flaky on this),
// and the next success in that second clears it.
func TestFailingInSameSecond(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(300 * time.Millisecond)
	f.srv.status = http.StatusBadGateway
	if err := f.svc.Sync(ctx, nil, false, "test"); err == nil {
		t.Fatal("sync against HTTP 502 succeeded")
	}
	st, err := f.svc.Status(ctx)
	if err != nil || !st[0].Failing() || !strings.Contains(st[0].LastError, "HTTP 502") {
		t.Fatalf("failure in the second of the last success not shown: %+v %v", st, err)
	}
	f.now = f.now.Add(300 * time.Millisecond)
	f.srv.status = 0
	if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	if st, _ = f.svc.Status(ctx); st[0].Failing() || st[0].LastError != "" {
		t.Fatalf("success after the failure still failing: %+v", st[0])
	}
}

// TestFailingAfterClockStepsBack: the wall clock can step back between a
// success and the next attempt (NTP, a resumed VM). The failure then has
// an earlier time than the success before it and must still show
// (TestFeedsListAndSync was flaky on this).
func TestFailingAfterClockStepsBack(t *testing.T) {
	for _, step := range []time.Duration{3 * time.Second, 24 * time.Hour} {
		t.Run(step.String(), func(t *testing.T) {
			f := newFixture(t, nil)
			ctx := context.Background()
			if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
				t.Fatal(err)
			}
			f.now = f.now.Add(-step)
			f.srv.status = http.StatusBadGateway
			if err := f.svc.Sync(ctx, nil, false, "test"); err == nil {
				t.Fatal("sync against HTTP 502 succeeded")
			}
			st, err := f.svc.Status(ctx)
			if err != nil || !st[0].Failing() || !strings.Contains(st[0].LastError, "HTTP 502") {
				t.Fatalf("failure after the clock stepped back not shown: %+v %v", st, err)
			}
			f.srv.status = 0
			if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
				t.Fatal(err)
			}
			if st, _ = f.svc.Status(ctx); st[0].Failing() || st[0].LastError != "" {
				t.Fatalf("success after the failure still failing: %+v", st[0])
			}
		})
	}
}

// TestDueAfterClockStepsBack: a clock that ran a day ahead is corrected
// after a sync. The feed is due at once, not a day later.
func TestDueAfterClockStepsBack(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	now := f.now
	f.now = now.Add(24 * time.Hour)
	if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	f.now = now
	states, err := f.st.FeedStates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !due(f.src, states[f.src.Name], f.now) {
		t.Fatalf("not due after the clock stepped back: %+v", states[f.src.Name])
	}
	// The sync records the corrected time: not due again right away.
	f.svc.syncDue(ctx)
	if states, err = f.st.FeedStates(ctx); err != nil {
		t.Fatal(err)
	}
	if st := states[f.src.Name]; len(f.srv.requests) != 2 || !st.LastSuccess.Equal(now.Truncate(time.Second)) || due(f.src, st, f.now) {
		t.Fatalf("requests %d, state %+v", len(f.srv.requests), st)
	}
}
