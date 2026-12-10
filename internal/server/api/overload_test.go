package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An upload that finds every ingest slot taken is answered with 503 and
// Retry-After, not left to run into the server's write timeout (which closes
// the connection without an answer).
func TestUploadRefusedWhenIngestSlotsAreTaken(t *testing.T) {
	f := setup(t, func(o *Options) { o.MaxIngests = 1; o.IngestWait = 50 * time.Millisecond })
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "db-01", Mode: "upload"}); code != http.StatusCreated {
		t.Fatalf("create host: %d %v", code, body)
	}
	tok := f.ingestToken(t, "db-01")
	t0 := time.Unix(f.now.Load(), 0).UTC()

	// The first upload is admitted and holds the only slot while its body
	// is still on the way.
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.srv.URL+"/api/v1/snapshots", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	type result struct {
		code int
		err  error
	}
	first := make(chan result, 1)
	go func() {
		resp, err := f.srv.Client().Do(req)
		if err != nil {
			first <- result{err: err}
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		first <- result{code: resp.StatusCode}
	}()
	body := uploadSnapshot(t0, "3.0.11-1")
	if _, err := pw.Write(body[:10]); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); len(f.api.ingestSlots) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the first upload never took the ingest slot")
		}
	}

	// The second upload waits IngestWait for the slot, then is refused.
	sreq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.srv.URL+"/api/v1/snapshots",
		strings.NewReader(string(uploadSnapshot(t0, "3.0.12-1"))))
	if err != nil {
		t.Fatal(err)
	}
	sreq.Header.Set("Authorization", "Bearer "+tok)
	sreq.Header.Set("Content-Type", "application/json")
	resp, err := f.srv.Client().Do(sreq)
	if err != nil {
		t.Fatalf("refused upload got no answer: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "10" {
		t.Fatalf("second upload: %d Retry-After=%q %s", resp.StatusCode, resp.Header.Get("Retry-After"), raw)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || !strings.Contains(fmt.Sprint(m["error"]), "busy") {
		t.Errorf("refusal body %s", raw)
	}

	// The admitted upload completes normally and frees the slot.
	if _, err := pw.Write(body[10:]); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	if r := <-first; r.err != nil || r.code != http.StatusOK {
		t.Fatalf("admitted upload: %d %v", r.code, r.err)
	}
	f.now.Store(t0.Add(time.Minute).Unix())
	if code, body := f.post(t, "/api/v1/snapshots", tok, uploadSnapshot(t0.Add(time.Minute), "3.0.12-1"), ""); code != http.StatusOK {
		t.Errorf("upload after the slot was freed: %d %v", code, body)
	}
}

// Requests other than uploads and offline bundles are answered with 503 when
// they are not done within the request timeout.
func TestBoundedAnswersSlowRequests(t *testing.T) {
	s := &Server{log: slog.New(slog.NewTextHandler(io.Discard, nil)), requestTimeout: 20 * time.Millisecond}
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(200 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	h := s.bounded(slow)
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/api/v1/actions", http.StatusServiceUnavailable},
		{http.MethodGet, "/api/v1/snapshots", http.StatusServiceUnavailable},
		{http.MethodPost, "/api/v1/snapshots", http.StatusOK},
		{http.MethodGet, "/api/v1/feeds/export", http.StatusOK},
		{http.MethodPost, "/api/v1/feeds/import", http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Errorf("%s %s: %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if tc.want == http.StatusServiceUnavailable {
			var m map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil || m["error"] == nil {
				t.Errorf("%s %s: body %q is not a JSON error", tc.method, tc.path, rec.Body.String())
			}
		}
	}
}
