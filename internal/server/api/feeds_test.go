package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/feeds/bundle"
	"github.com/ropslabs/provenum/internal/server/store"
)

type fakeFeeds struct {
	mu      sync.Mutex
	offline bool
	calls   []string
	export  string // "", "nothing" or "fail-midway"
	failing bool   // the latest attempt failed, after the clock stepped back
}

func (f *fakeFeeds) Status(context.Context) ([]feeds.Status, error) {
	ok := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	st := feeds.Status{
		Source:    feeds.Source{Name: "kev", Title: "KEV", URL: "https://example.org/kev.json", Attribution: "CISA (CC0 1.0)", Interval: time.Hour, StaleAfter: 2 * time.Hour},
		State:     feeds.StateOK,
		FeedState: store.FeedState{Name: "kev", Gen: 2, Records: 3, LastSuccess: ok},
	}
	if f.failing {
		st.LastError, st.LastErrorAt = "fetch: HTTP 502", ok.Add(-time.Hour)
	}
	return []feeds.Status{st}, nil
}

func (f *fakeFeeds) Start(names []string, force bool, actor string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.offline {
		return nil, feeds.ErrOffline
	}
	for _, n := range names {
		if n != "kev" {
			return nil, fmt.Errorf("%w %q", feeds.ErrUnknownFeed, n)
		}
	}
	f.calls = append(f.calls, fmt.Sprintf("%v force=%v %s", names, force, actor))
	return []string{"kev"}, nil
}

func (f *fakeFeeds) Offline() bool { return f.offline }

func (f *fakeFeeds) ExportBundle(_ context.Context, w io.Writer) (bundle.Manifest, error) {
	switch f.export {
	case "nothing":
		return bundle.Manifest{Omitted: []bundle.Omitted{{Name: "kev", Reason: "no data on the exporting server"}}}, feeds.ErrNothingToExport
	case "fail-midway":
		_, _ = w.Write([]byte("partial"))
		return bundle.Manifest{}, errors.New("disk error")
	}
	_, err := w.Write([]byte("TAR"))
	return bundle.Manifest{}, err
}

func (f *fakeFeeds) ImportBundle(_ context.Context, r io.Reader, force bool, actor string) (feeds.BundleResult, error) {
	b, _ := io.ReadAll(r)
	if string(b) != "TAR" {
		return feeds.BundleResult{}, fmt.Errorf("%w: not a tar file", feeds.ErrBundle)
	}
	f.mu.Lock()
	f.calls = append(f.calls, fmt.Sprintf("import force=%v %s", force, actor))
	f.mu.Unlock()
	return feeds.BundleResult{Feeds: []feeds.BundleFeedResult{{Name: "kev", Outcome: feeds.OutcomeUpdated, Records: 4}}}, nil
}

func (f *fixture) raw(t *testing.T, method, path, token, body string) (int, string, http.Header, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, f.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header, err
}

func TestFeedBundleEndpoints(t *testing.T) {
	f := setup(t)
	_, body := f.createToken(t, f.admin, CreateTokenRequest{Name: "reader", Scopes: []string{"read"}})
	reader, _ := body["secret"].(string)

	code, got, h, err := f.raw(t, http.MethodGet, "/api/v1/feeds/export", f.admin, "")
	if err != nil || code != http.StatusOK || got != "TAR" || h.Get("Content-Type") != "application/x-tar" ||
		!strings.HasPrefix(h.Get("Content-Disposition"), `attachment; filename="provenum-feeds-`) {
		t.Fatalf("export: %d %q %v %v", code, got, h, err)
	}
	if code, _, _, _ := f.raw(t, http.MethodGet, "/api/v1/feeds/export", reader, ""); code != http.StatusForbidden {
		t.Errorf("export with read scope: %d", code)
	}
	f.feeds.export = "nothing"
	if code, got, _, _ := f.raw(t, http.MethodGet, "/api/v1/feeds/export", f.admin, ""); code != http.StatusConflict ||
		!strings.Contains(got, "no feed data to export (kev: no data on the exporting server)") {
		t.Errorf("nothing to export: %d %s", code, got)
	}
	// An error after the first byte cuts the connection: no complete answer.
	f.feeds.export = "fail-midway"
	if code, got, _, err := f.raw(t, http.MethodGet, "/api/v1/feeds/export", f.admin, ""); err == nil && code == http.StatusOK && got == "partial" {
		t.Errorf("a failed export looks complete")
	}

	if code, _, _, _ := f.raw(t, http.MethodPost, "/api/v1/feeds/import", reader, "TAR"); code != http.StatusForbidden {
		t.Errorf("import with read scope: %d", code)
	}
	if code, got, _, _ := f.raw(t, http.MethodPost, "/api/v1/feeds/import", f.admin, "junk"); code != http.StatusBadRequest ||
		!strings.Contains(got, "invalid bundle: not a tar file") {
		t.Errorf("bad bundle: %d %s", code, got)
	}
	code, got, _, _ = f.raw(t, http.MethodPost, "/api/v1/feeds/import?force=true", f.admin, "TAR")
	if code != http.StatusOK || !strings.Contains(got, `"outcome":"updated"`) {
		t.Fatalf("import: %d %s", code, got)
	}
	if last := f.feeds.calls[len(f.feeds.calls)-1]; !strings.HasPrefix(last, "import force=true tok") {
		t.Errorf("calls %v", f.feeds.calls)
	}
}

func TestFeedsEndpoints(t *testing.T) {
	f := setup(t)
	code, body := f.createToken(t, f.admin, CreateTokenRequest{Name: "reader", Scopes: []string{"read"}})
	if code != http.StatusCreated {
		t.Fatalf("create token: %d %v", code, body)
	}
	reader, _ := body["secret"].(string)

	f.feeds.failing = true
	code, body, _ = f.do(t, http.MethodGet, "/api/v1/feeds", reader, nil)
	if code != http.StatusOK {
		t.Fatalf("list: %d %v", code, body)
	}
	fs, _ := body["feeds"].([]any)
	if len(fs) != 1 {
		t.Fatalf("feeds %v", body)
	}
	kev, _ := fs[0].(map[string]any)
	if kev["name"] != "kev" || kev["records"] != float64(3) || kev["state"] != "ok" || kev["attribution"] != "CISA (CC0 1.0)" {
		t.Fatalf("feeds %v", body)
	}
	if kev["last_error"] != "fetch: HTTP 502" {
		t.Errorf("an error dated before the last success is not shown: %v", kev)
	}

	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/feeds/sync", reader, FeedSyncRequest{}); code != http.StatusForbidden {
		t.Errorf("sync with read scope: %d", code)
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/feeds/sync", f.admin, FeedSyncRequest{Force: true}); code != http.StatusBadRequest {
		t.Errorf("force without names: %d", code)
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/feeds/sync", f.admin, FeedSyncRequest{Feeds: []string{"nope"}}); code != http.StatusNotFound {
		t.Errorf("unknown feed: %d", code)
	}
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/feeds/sync", f.admin, FeedSyncRequest{Feeds: []string{"kev"}, Force: true})
	if code != http.StatusAccepted || fmt.Sprint(body["started"]) != "[kev]" {
		t.Fatalf("sync: %d %v", code, body)
	}
	if len(f.feeds.calls) != 1 || f.feeds.calls[0][:20] != "[kev] force=true tok" {
		t.Errorf("calls %v", f.feeds.calls)
	}
	f.feeds.offline = true
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/feeds/sync", f.admin, FeedSyncRequest{}); code != http.StatusConflict {
		t.Errorf("offline: %d", code)
	}
}
