package api

import (
	"net/http"
	"strconv"
	"time"
)

// Every request gets an answer. A request that runs past the server's
// WriteTimeout would be cut off without one, and the client would see a
// closed connection (EOF): it cannot tell whether its upload was taken.
// So, under load:
//   - snapshot uploads wait at most IngestWait for one of MaxIngests ingest
//     slots and are otherwise refused with 503 and Retry-After; an admitted
//     upload gets its answer however long the ingest takes (ingestDeadline);
//   - every other request is answered with 503 when it is not done shortly
//     before the WriteTimeout (requestTimeout), except offline bundles,
//     which set their own deadline (bundleDeadline).
const (
	// DefaultMaxIngests: ingests share one database writer, so more at once
	// only wait longer for it.
	DefaultMaxIngests = 4
	// DefaultIngestWait is how long an upload waits for an ingest slot.
	DefaultIngestWait = 15 * time.Second
	// ingestRetryAfter is what a refused upload is told to wait.
	ingestRetryAfter = 10 * time.Second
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
		t := time.NewTimer(s.ingestWait)
		defer t.Stop()
		select {
		case s.ingestSlots <- struct{}{}:
		case <-t.C:
			w.Header().Set("Retry-After", strconv.Itoa(int(ingestRetryAfter/time.Second)))
			writeError(w, http.StatusServiceUnavailable, "the server is busy with other uploads; retry after "+
				strconv.Itoa(int(ingestRetryAfter/time.Second))+" seconds")
			s.log.Debug("upload refused: no ingest slot", "waited", s.ingestWait)
			return nil, false
		case <-r.Context().Done():
			return nil, false
		}
	}
	// Admitted: the answer must arrive, also when the ingest waits for the
	// database writer longer than the server's usual timeouts.
	extendDeadlines(w, ingestDeadline)
	return func() { <-s.ingestSlots }, true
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
