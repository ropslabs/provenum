package api

import (
	"cmp"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Every request gets an answer. A request that runs past the server's
// WriteTimeout would be cut off without one, and the client would see a
// closed connection (EOF): it cannot tell whether its upload was taken.
// So, under load:
//   - snapshot uploads wait at most IngestWait for one of MaxIngests ingest
//     slots and are otherwise refused with 503 and Retry-After; an admitted
//     upload gets its answer however long the ingest takes (ingestDeadline).
//     Retry-After tells each refused upload its own time (retryQueue), so
//     a fleet that uploads at once comes back spread out, not all again;
//   - every other request is answered with 503 when it is not done shortly
//     before the WriteTimeout (requestTimeout), except offline bundles,
//     which set their own deadline (bundleDeadline).
const (
	// DefaultMaxIngests: ingests share one database writer, so more at once
	// only wait longer for it.
	DefaultMaxIngests = 4
	// DefaultIngestWait is how long an upload waits for an ingest slot.
	DefaultIngestWait = 15 * time.Second
	// minRetryAfter and maxRetryAfter bound what a refused upload is told
	// to wait; maxRetryAfter is a usual upload interval.
	minRetryAfter = 10 * time.Second
	maxRetryAfter = 15 * time.Minute
	// defaultIngestTime is assumed before an ingest was measured.
	defaultIngestTime = 2 * time.Second
	// ingestDeadline bounds reading and answering an admitted upload.
	ingestDeadline = 5 * time.Minute
	// requestTimeout answers a slow request with 503 before writeTimeout
	// would cut it off.
	requestTimeout = writeTimeout - 10*time.Second
)

// timeoutBody is the answer to a request that ran past requestTimeout.
const timeoutBody = `{"error":"the server did not finish the request in time (busy); try again later"}`

// admitIngest waits for an ingest slot. Without one within s.ingestWait it
// answers 503 with Retry-After and returns false. The caller must call
// release when it returns true.
func (s *Server) admitIngest(w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	select {
	case s.ingestSlots <- struct{}{}:
	default:
		s.retries.waiting(1)
		t := time.NewTimer(s.ingestWait)
		defer t.Stop()
		select {
		case s.ingestSlots <- struct{}{}:
			s.retries.waiting(-1)
		case <-t.C:
			s.retries.waiting(-1)
			after := s.retries.next(time.Now(), cap(s.ingestSlots))
			secs := strconv.Itoa(int(after / time.Second))
			w.Header().Set("Retry-After", secs)
			writeError(w, http.StatusServiceUnavailable, "the server is busy with other uploads; retry after "+secs+" seconds")
			s.log.Debug("upload refused: no ingest slot", "waited", s.ingestWait, "retry_after", after)
			return nil, false
		case <-r.Context().Done():
			s.retries.waiting(-1)
			return nil, false
		}
	}
	// Admitted: the answer must arrive, also when the ingest waits for the
	// database writer longer than the server's usual timeouts.
	extendDeadlines(w, ingestDeadline)
	return func() {
		s.retries.released(time.Now())
		<-s.ingestSlots
	}, true
}

// retryQueue hands out the times at which refused uploads should come
// back: one after the other, at the rate the server admits uploads while
// others wait for a slot, behind the uploads waiting now, as if they all
// waited in one queue. A fleet refused at once is told times spread over
// how long it takes to ingest it, so the retries find free slots instead
// of being refused again; with curl --retry 5 a host is refused at most a
// few times, and nothing is lost. A time handed out to a client that does
// not come back costs only a free slot for a moment.
//
// The rate is measured, not derived from how long an ingest takes: an
// ingest mostly takes milliseconds, but the slots are held while it waits
// for the single database writer, which the matcher shares.
type retryQueue struct {
	mu   sync.Mutex
	last time.Time     // the last time handed out
	gap  time.Duration // moving average between two releases while uploads wait
	// wait counts the uploads waiting for a slot; prev is the last release
	// while one waited (zero: none since the slots were last free).
	wait int
	prev time.Time
}

// waiting adds d to the uploads waiting for a slot.
func (q *retryQueue) waiting(d int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.wait += d
}

// released records that an ingest gave its slot back.
func (q *retryQueue) released(now time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.wait == 0 {
		q.prev = time.Time{} // the gap until the next release is idle time
		return
	}
	if !q.prev.IsZero() {
		g := now.Sub(q.prev)
		if q.gap == 0 {
			q.gap = g
		} else {
			q.gap = (7*q.gap + g) / 8
		}
	}
	q.prev = now
}

// next returns how long a refused upload should wait: until the next free
// place in the queue behind the uploads waiting now, at least
// minRetryAfter, at most maxRetryAfter, in whole seconds. Before a rate
// was measured, an ingest is assumed to take defaultIngestTime per slot.
func (q *retryQueue) next(now time.Time, slots int) time.Duration {
	q.mu.Lock()
	defer q.mu.Unlock()
	per := cmp.Or(q.gap, defaultIngestTime/time.Duration(max(slots, 1)))
	if start := now.Add(time.Duration(q.wait) * per); q.last.Before(start) {
		q.last = start
	}
	q.last = q.last.Add(per)
	d := min(max(q.last.Sub(now), minRetryAfter), maxRetryAfter)
	return d.Round(time.Second)
}

// extendDeadlines lets one request read and write for d from now.
func extendDeadlines(w http.ResponseWriter, d time.Duration) {
	rc := http.NewResponseController(w)
	at := time.Now().Add(d)
	// Not every writer supports deadlines (tests); the defaults then apply.
	_ = rc.SetReadDeadline(at)
	_ = rc.SetWriteDeadline(at)
}

// bounded answers every request that is not done within requestTimeout with
// 503, except those with their own deadlines (uploads, offline bundles).
func (s *Server) bounded(next http.Handler) http.Handler {
	limited := http.TimeoutHandler(next, s.requestTimeout, timeoutBody)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/snapshots":
			next.ServeHTTP(w, r)
		case r.URL.Path == "/api/v1/feeds/export" || r.URL.Path == "/api/v1/feeds/import":
			next.ServeHTTP(w, r) // large: the handlers set bundleDeadline
		default:
			limited.ServeHTTP(w, r)
		}
	})
}
