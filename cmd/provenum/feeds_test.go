package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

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

	startAPIFull(t, nil, nil, func(st *store.SQLite, o *api.Options) {
		sources := feeds.Defaults()[:1]
		sources[0].URL = src.URL + "/kev.json"
		svc, err := feeds.New(t.Context(), st, slog.New(slog.NewTextHandler(io.Discard, nil)), sources,
			feeds.Options{Dir: t.TempDir(), HTTPClient: src.Client()})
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
