package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuffer is a log destination for handlers running concurrently.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// An upload that finds every ingest slot taken is answered with 503 and
// Retry-After, not left to run into the server's write timeout (which closes
// the connection without an answer).
func TestUploadRefusedWhenIngestSlotsAreTaken(t *testing.T) {
	f := setup(t, func(o *Options) { o.MaxIngests = 1; o.IngestWait = 50 * time.Millisecond })
	var logs lockedBuffer
	f.api.log = slog.New(slog.NewTextHandler(&logs, nil)) // info and above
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
	for deadline := time.Now().Add(5 * time.Second); f.api.gate.busy() == 0; time.Sleep(time.Millisecond) {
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
	if err := json.Unmarshal(raw, &m); err != nil || m["error"] != "the server is busy with other uploads: not stored, retry after 10 seconds" {
		t.Errorf("refusal body %s", raw)
	}
	// A refusal is a warning: the upload's data was not stored. It names the
	// host, never the ingest token, not even the part kept as its hint
	// ("pvn_ing_" and 6 characters).
	l := logs.String()
	if !strings.Contains(l, `level=WARN msg="upload refused: no ingest slot" host=db-01`) {
		t.Errorf("log %s", l)
	}
	if body := strings.TrimPrefix(tok, "pvn_ing_"); len(body) < 6 || strings.Contains(l, body[:6]) {
		t.Errorf("the log holds the ingest token or its hint: %s", l)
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

// Uploads refused at once are told times one after the other, at the rate
// the server ingests, within the bounds.
func TestRetryQueue(t *testing.T) {
	var q retryQueue
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	// Not measured yet: 2 s per ingest and 4 slots, one place per 0.5 s.
	var got []time.Duration
	for range 30 {
		got = append(got, q.next(now, 4))
	}
	if got[0] != minRetryAfter || got[19] != minRetryAfter || got[21] != 11*time.Second || got[29] != 15*time.Second {
		t.Errorf("spread %v", got)
	}

	// Releases without uploads waiting are idle time, not a rate.
	q.released(now)
	q.released(now.Add(time.Hour))
	if q.gap != 0 {
		t.Errorf("idle gap %s", q.gap)
	}
	// Uploads waiting: one release per second is the rate; the moving
	// average follows, not one sample.
	q.waiting(10)
	for i := range 4 {
		q.released(now.Add(time.Duration(i) * time.Second))
	}
	if q.gap != time.Second {
		t.Errorf("gap %s", q.gap)
	}
	q.released(now.Add(12 * time.Second))
	if q.gap != 2*time.Second {
		t.Errorf("average %s", q.gap)
	}

	// A day later: behind the 10 waiting uploads, at 2 s each.
	later := now.Add(24 * time.Hour)
	if d := q.next(later, 4); d != 22*time.Second {
		t.Errorf("behind the waiting %s", d)
	}
	q.waiting(-10)
	// A whole fleet: capped at maxRetryAfter.
	for range 5000 {
		q.next(later, 4)
	}
	if d := q.next(later, 4); d != maxRetryAfter {
		t.Errorf("cap %s", d)
	}
	// Another day later, with the queue run empty: back to the minimum.
	if d := q.next(later.Add(24*time.Hour), 4); d != minRetryAfter {
		t.Errorf("a day later %s", d)
	}
}

// A freed ingest slot goes to a refused host that comes back before first
// attempts that waited longer; a host counts as coming back until the time
// it was told plus retryGrace, and no longer once admitted.
func TestIngestGateReturnsFirst(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	g := newIngestGate(1)
	slot := func() *slotWaiter { return &slotWaiter{granted: make(chan struct{})} }
	granted := func(w *slotWaiter) bool {
		select {
		case <-w.granted:
			return true
		default:
			return false
		}
	}

	held := slot()
	if !g.take(held, "a", now) || g.busy() != 1 {
		t.Fatal("a free slot was not taken")
	}
	// c waits and is refused, told to come back in 10 s.
	c := slot()
	if g.take(c, "c", now) || !g.leave(c) {
		t.Fatal("c was not queued")
	}
	g.refused("c", now, now.Add(10*time.Second))

	b, cAgain, d := slot(), slot(), slot()
	g.take(b, "b", now.Add(time.Second))         // first attempt
	g.take(cAgain, "c", now.Add(11*time.Second)) // c's return, after b
	g.take(d, "d", now.Add(12*time.Second))      // first attempt
	if g.waiting() != 3 {
		t.Fatalf("waiting %d", g.waiting())
	}
	g.release()
	if !granted(cAgain) || granted(b) || granted(d) {
		t.Fatal("the slot did not go to c's return")
	}
	g.admitted("c")
	g.release()
	if !granted(b) || granted(d) {
		t.Fatal("first attempts are not in arrival order")
	}
	// Granted while it gave up: leave says so, and the slot is its own.
	g.release()
	if g.leave(d) || !granted(d) || g.busy() != 1 {
		t.Fatal("a granted slot was taken back")
	}
	g.release()
	if g.busy() != 0 {
		t.Fatalf("busy %d after every release", g.busy())
	}

	// c was admitted: a later upload is a first attempt again. e comes back
	// too late (after 10 s plus retryGrace): a first attempt as well.
	g.refused("e", now, now.Add(10*time.Second))
	g.take(held, "a", now)
	late, cLater, ePunctual := slot(), slot(), slot()
	g.take(late, "e", now.Add(10*time.Second+retryGrace+time.Second))
	g.take(cLater, "c", now.Add(10*time.Second+retryGrace+2*time.Second))
	g.refused("e", now.Add(time.Hour), now.Add(time.Hour+10*time.Second))
	g.take(ePunctual, "e", now.Add(time.Hour+10*time.Second))
	g.release()
	if !granted(ePunctual) || granted(late) || granted(cLater) {
		t.Fatal("only e's punctual return goes first")
	}
	g.release()
	if !granted(late) {
		t.Fatal("a late return waits as a first attempt, in arrival order")
	}
}
