package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
)

func TestFeedsListAndSync(t *testing.T) {
	body, err := os.ReadFile("../../testdata/feeds/kev/catalog-excerpt.json")
	if err != nil {
		t.Fatal(err)
	}
	var failing atomic.Bool
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failing.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Last-Modified", "Fri, 04 Dec 2026 18:49:17 GMT")
		_, _ = w.Write(body)
	}))
	t.Cleanup(src.Close)

	// A clock of its own: the test must not depend on the machine's wall
	// clock, which may step (TestFailingAfterClockStepsBack in feeds).
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	startAPIFull(t, nil, nil, func(st *store.SQLite, o *api.Options) {
		sources := feeds.Defaults()[:1]
		sources[0].URL = src.URL + "/kev.json"
		svc, err := feeds.New(t.Context(), st, slog.New(slog.NewTextHandler(io.Discard, nil)), sources,
			feeds.Options{Dir: t.TempDir(), HTTPClient: src.Client(), Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc.Wait)
		o.Feeds = svc
	})

	out, err := cli(t, "", "feeds")
	if err != nil || !strings.Contains(out, "kev   no data  -          never") {
		t.Fatalf("feeds before sync: %v\n%s", err, out)
	}
	if out, err = cli(t, "", "feeds", "sync"); err != nil || !strings.Contains(out, "updated    kev: 4 records") {
		t.Fatalf("sync: %v\n%s", err, out)
	}
	if out, err = cli(t, "", "feeds"); err != nil || !strings.Contains(out, "kev   ok     2026-12-04 18:49 UTC") || !strings.Contains(out, " 4\n") ||
		!strings.Contains(out, "Data sources:\n  kev  CISA Known Exploited Vulnerabilities Catalog, www.cisa.gov (CC0 1.0)\n") {
		t.Fatalf("feeds after sync: %v\n%s", err, out)
	}
	if out, err = cli(t, "", "feeds", "sync", "kev"); err != nil || !strings.Contains(out, "unchanged  kev") {
		t.Fatalf("second sync: %v\n%s", err, out)
	}

	failing.Store(true)
	out, err = cli(t, "", "feeds", "sync", "kev")
	if err == nil || !strings.Contains(out, "failed     kev: fetch: HTTP 502") || !strings.Contains(err.Error(), "last good data stays") {
		t.Fatalf("failing sync: %v\n%s", err, out)
	}
	out, err = cli(t, "", "feeds")
	if err != nil || !strings.Contains(out, "kev: last attempt failed") || !strings.Contains(out, "(the last good data stays): fetch: HTTP 502") {
		t.Fatalf("feeds after failure: %v\n%s", err, out)
	}

	if _, err = cli(t, "", "feeds", "sync", "--force"); err == nil || !strings.Contains(err.Error(), "--force needs the feeds named") {
		t.Fatalf("force without names: %v", err)
	}
	if _, err = cli(t, "", "feeds", "sync", "nope"); err == nil || !strings.Contains(err.Error(), "unknown feed") {
		t.Fatalf("unknown feed: %v", err)
	}
	out, err = cli(t, "", "feeds", "--json")
	var resp api.FeedsResponse
	if err != nil || json.Unmarshal([]byte(out), &resp) != nil || len(resp.Feeds) != 1 || resp.Feeds[0].Records != 4 || resp.Feeds[0].LastError == "" {
		t.Fatalf("json: %v\n%s", err, out)
	}
}

func TestFeedsExportImport(t *testing.T) {
	body, err := os.ReadFile("../../testdata/feeds/kev/catalog-excerpt.json")
	if err != nil {
		t.Fatal(err)
	}
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Last-Modified", "Fri, 04 Dec 2026 18:49:17 GMT")
		_, _ = w.Write(body)
	}))
	t.Cleanup(src.Close)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	service := func(st *store.SQLite, offline bool) *feeds.Service {
		sources := feeds.Defaults()
		for i := range sources {
			sources[i].URL = src.URL + "/" + sources[i].Name
		}
		svc, err := feeds.New(t.Context(), st, log, sources, feeds.Options{Dir: t.TempDir(), HTTPClient: src.Client(), Offline: offline})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc.Wait)
		return svc
	}

	// The online server.
	startAPIFull(t, nil, nil, func(st *store.SQLite, o *api.Options) { o.Feeds = service(st, false) })
	if out, err := cli(t, "", "feeds", "sync", "kev"); err != nil {
		t.Fatalf("sync: %v\n%s", err, out)
	}
	file := filepath.Join(t.TempDir(), "bundle.tar")
	out, err := cli(t, "", "feeds", "export", "-o", file)
	if err != nil || !strings.Contains(out, "Wrote "+file) || !strings.Contains(out, "kev                      4 records  data from 2026-12-04 18:49 UTC") ||
		!strings.Contains(out, "debian-tracker           left out: the licence of the Debian tracker data is not clarified yet") {
		t.Fatalf("export: %v\n%s", err, out)
	}
	if _, err := cli(t, "", "feeds", "export", "-o", file); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("export over an existing file: %v", err)
	}
	if left, _ := filepath.Glob(file + ".partial"); len(left) != 0 {
		t.Fatalf("partial file left: %v", left)
	}

	// The offline server.
	startAPIFull(t, nil, nil, func(st *store.SQLite, o *api.Options) { o.Feeds = service(st, true) })
	out, err = cli(t, "", "feeds", "import", file)
	if err != nil || !strings.Contains(out, "updated    kev: 4 records") || !strings.Contains(out, "left out   debian-tracker: ") {
		t.Fatalf("import: %v\n%s", err, out)
	}
	if out, err = cli(t, "", "feeds", "import", file); err != nil || !strings.Contains(out, "unchanged  kev") {
		t.Fatalf("second import: %v\n%s", err, out)
	}
	out, err = cli(t, "", "feeds")
	if err != nil || !strings.Contains(out, "Offline mode") || !strings.Contains(out, "kev                      ok") ||
		!strings.Contains(out, "debian-tracker: not in offline bundles: the licence") {
		t.Fatalf("feeds on the offline server: %v\n%s", err, out)
	}

	// A damaged bundle is refused as a whole.
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(data, []byte("CVE-2021-3156"))
	if i < 0 {
		t.Fatal("KEV data not found in the bundle")
	}
	data[i+5] ^= 1
	damaged := filepath.Join(t.TempDir(), "damaged.tar")
	if err := os.WriteFile(damaged, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cli(t, "", "feeds", "import", damaged); err == nil || !strings.Contains(err.Error(), "invalid bundle") {
		t.Fatalf("damaged bundle: %v", err)
	}
}

// A release missing from the source is shown with the time it went missing
// (ADR 0011).
func TestPrintFeedsFrozenRelease(t *testing.T) {
	since := time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)
	resp := api.FeedsResponse{Feeds: []api.FeedInfo{{Name: "debian-tracker", State: "ok", Records: 15,
		Attribution: "Debian Security Tracker", Releases: []string{"bookworm", "trixie"},
		FrozenReleases: map[string]time.Time{"trixie": since}}}}
	var b bytes.Buffer
	if err := printFeeds(&b, resp, since.Add(5*time.Hour)); err != nil {
		t.Fatal(err)
	}
	want := "debian-tracker: release trixie missing from the source since 2026-12-07 02:00 UTC (5h ago); its last good data is kept, out of date\n"
	if !strings.Contains(b.String(), want) {
		t.Fatalf("got\n%s", b.String())
	}
}
