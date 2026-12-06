package api

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
)

type fakeFeeds struct {
	mu      sync.Mutex
	offline bool
	calls   []string
}

func (f *fakeFeeds) Status(context.Context) ([]feeds.Status, error) {
	ok := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	return []feeds.Status{{
		Source: feeds.Source{Name: "kev", Title: "KEV", URL: "https://example.org/kev.json", Attribution: "CISA (CC0 1.0)", Interval: time.Hour, StaleAfter: 2 * time.Hour},
		State:  feeds.StateOK,
		FeedState: store.FeedState{Name: "kev", Gen: 2, Records: 3, LastSuccess: ok,
			LastError: "fetch: HTTP 502", LastErrorAt: ok.Add(-time.Hour)},
	}}, nil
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

func TestFeedsEndpoints(t *testing.T) {
	f := setup(t)
	code, body := f.createToken(t, f.admin, CreateTokenRequest{Name: "reader", Scopes: []string{"read"}})
	if code != http.StatusCreated {
		t.Fatalf("create token: %d %v", code, body)
	}
	reader, _ := body["secret"].(string)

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
	if _, ok := kev["last_error"]; ok {
		t.Errorf("an error older than the last success is shown: %v", kev)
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
