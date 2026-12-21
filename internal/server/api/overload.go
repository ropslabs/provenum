package api

import (
	"cmp"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Every request gets an answer. A request that runs past the server's
// WriteTimeout would be cut off without one, and the client would see a
// closed connection (EOF): it cannot tell whether its upload was taken.
// So, under load:
//   - snapshot uploads wait at most IngestWait for one of MaxIngests ingest
//     slots (a refused host's return before first attempts: ingestGate)
//     and are otherwise refused with 503 and Retry-After; an admitted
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

// admitIngest waits for an ingest slot for an upload of the host (ID and
// name, for the log). Without one
// within s.ingestWait it answers 503 with Retry-After and returns false. The
// caller must call release when it returns true.
func (s *Server) admitIngest(w http.ResponseWriter, r *http.Request, hostID, hostName string) (release func(), ok bool) {
	slot := &slotWaiter{granted: make(chan struct{})}
	if !s.gate.take(slot, hostID, time.Now()) {
		s.retries.waiting(1)
		t := time.NewTimer(s.ingestWait)
		defer t.Stop()
		var timedOut bool
		select {
		case <-slot.granted:
		case <-t.C:
			timedOut = true
		case <-r.Context().Done():
		}
		s.retries.waiting(-1)
		if s.gate.leave(slot) {
			if !timedOut {
				return nil, false // the client is gone
			}
			now := time.Now()
			after := s.retries.next(now, s.gate.slots)
			s.gate.refused(hostID, now, now.Add(after))
			secs := strconv.Itoa(int(after / time.Second))
			w.Header().Set("Retry-After", secs)
			writeError(w, http.StatusServiceUnavailable, "the server is busy with other uploads: not stored, retry after "+secs+" seconds")
			s.log.Warn("upload refused: no ingest slot", "host", hostName, "waited", s.ingestWait, "retry_after", after,
				"waiting", s.gate.waiting())
			return nil, false
		}
		// Granted while it gave up: the slot is this upload's.
	}
	s.gate.admitted(hostID)
	// Admitted: the answer must arrive, also when the ingest waits for the
	// database writer longer than the server's usual timeouts.
	extendDeadlines(w, ingestDeadline)
	return func() {
		s.retries.released(time.Now())
		s.gate.release()
	}, true
}

// ingestGate admits snapshot uploads to a fixed number of ingest slots.
// Uploads that find every slot taken wait in two queues, each in arrival
// order, and a freed slot goes to the first upload of the first queue that
// is not empty:
//  1. returns: uploads of hosts refused within the time they were told to
//     wait (Retry-After) plus retryGrace;
//  2. first attempts.
//
// A Retry-After time reserves nothing. With one queue, first attempts that
// arrived while a refused host waited went before it, and it could be
// refused again on every attempt: 1 of 1,000 uploads was lost in the M4
// step 2 acceptance (ROADMAP; TestNoUploadRefusedOnEveryAttempt). The host
// is known from its ingest token, so this needs nothing from the client:
// curl --retry sends the same request every time.
type ingestGate struct {
	slots int
	mu    sync.Mutex
	q     slotQueue
	// returns holds, per host refused, until when an upload counts as its
	// return.
	returns map[string]time.Time
}

// retryGrace is how late after its Retry-After a refused host may come back
// and still go first.
const retryGrace = time.Minute

func newIngestGate(slots int) *ingestGate {
	return &ingestGate{slots: slots, q: slotQueue{free: slots}, returns: map[string]time.Time{}}
}

// take admits slot at once if a slot is free and nobody waits; otherwise it
// queues it and returns false.
func (g *ingestGate) take(slot *slotWaiter, hostID string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	until, ok := g.returns[hostID]
	return g.q.take(slot, ok && !now.After(until))
}

// leave takes slot out of its queue. It returns false if the slot was
// granted meanwhile.
func (g *ingestGate) leave(slot *slotWaiter) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.q.leave(slot)
}

// refused records that hostID was refused and told to come back at comeBack:
// its next upload until comeBack plus retryGrace counts as its return.
func (g *ingestGate) refused(hostID string, now, comeBack time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for h, until := range g.returns { // bounded by the number of hosts
		if now.After(until) {
			delete(g.returns, h)
		}
	}
	g.returns[hostID] = comeBack.Add(retryGrace)
}

// admitted forgets that hostID was refused.
func (g *ingestGate) admitted(hostID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.returns, hostID)
}

// release gives a slot back: to the next waiting upload, or free.
func (g *ingestGate) release() {
	g.mu.Lock()
	next := g.q.release()
	g.mu.Unlock()
	if next != nil {
		close(next.granted)
	}
}

// busy returns the slots in use.
func (g *ingestGate) busy() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.slots - g.q.free
}

// waiting returns the uploads waiting for a slot.
func (g *ingestGate) waiting() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.q.returns) + len(g.q.first)
}

// slotWaiter is an upload waiting for a slot; granted is closed when it has
// one.
type slotWaiter struct {
	granted chan struct{}
	done    atomic.Bool
}

// slotQueue is the gate's two queues and free slots.
type slotQueue struct {
	free           int
	returns, first []*slotWaiter
}

// take admits w if a slot is free and nobody waits, else queues it.
func (q *slotQueue) take(w *slotWaiter, isReturn bool) bool {
	if q.free > 0 && len(q.returns) == 0 && len(q.first) == 0 {
		q.free--
		w.done.Store(true)
		return true
	}
	if isReturn {
		q.returns = append(q.returns, w)
	} else {
		q.first = append(q.first, w)
	}
	return false
}

// leave removes w from its queue; false if it was granted a slot.
func (q *slotQueue) leave(w *slotWaiter) bool {
	if w.done.Load() {
		return false
	}
	for _, l := range []*[]*slotWaiter{&q.returns, &q.first} {
		if i := slices.Index(*l, w); i >= 0 {
			*l = slices.Delete(*l, i, i+1)
			return true
		}
	}
	return true
}

// release grants the freed slot to the first waiting return, else the
// first waiting first attempt, and returns it; with nobody waiting the
// slot is free and it returns nil.
func (q *slotQueue) release() *slotWaiter {
	for _, l := range []*[]*slotWaiter{&q.returns, &q.first} {
		if len(*l) > 0 {
			w := (*l)[0]
			*l = (*l)[1:]
			w.done.Store(true)
			return w
		}
	}
	q.free++
	return nil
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
