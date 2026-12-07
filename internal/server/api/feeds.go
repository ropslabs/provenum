package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/feeds/bundle"
)

// FeedService reports and starts feed syncs, and exports and imports
// offline bundles (feeds.Service).
type FeedService interface {
	Status(ctx context.Context) ([]feeds.Status, error)
	Start(names []string, force bool, actor string) ([]string, error)
	Offline() bool
	ExportBundle(ctx context.Context, w io.Writer) (bundle.Manifest, error)
	ImportBundle(ctx context.Context, r io.Reader, force bool, actor string) (feeds.BundleResult, error)
}

// FeedInfo is a feed's freshness (ADR 0011).
type FeedInfo struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	URL         string `json:"url"`
	Attribution string `json:"attribution"`
	State       string `json:"state"` // ok, stale, no data
	Syncing     bool   `json:"syncing,omitempty"`
	IntervalS   int64  `json:"interval_s"`
	StaleAfter  int64  `json:"stale_after_s"`
	// Note explains a gap, e.g. a feed offline bundles leave out.
	Note string `json:"note,omitempty"`

	LastAttempt    *time.Time `json:"last_attempt,omitempty"`
	LastSuccess    *time.Time `json:"last_success,omitempty"`
	LastChange     *time.Time `json:"last_change,omitempty"`
	SourceModified *time.Time `json:"source_modified,omitempty"`
	// LastError is set while the latest attempt failed.
	LastError   string     `json:"last_error,omitempty"`
	LastErrorAt *time.Time `json:"last_error_at,omitempty"`

	Records  int64    `json:"records"`
	Dropped  int64    `json:"dropped"`
	Releases []string `json:"releases,omitempty"`
	// FrozenReleases are releases the source no longer has, with the time
	// they went missing: their last good data is kept and is out of date
	// (ADR 0011).
	FrozenReleases map[string]time.Time `json:"frozen_releases,omitempty"`
	Size           int64                `json:"size"`
	// DataVersion and DataDate are what the source says its data is (EPSS:
	// model version and score date).
	DataVersion string `json:"data_version,omitempty"`
	DataDate    string `json:"data_date,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
}

// FeedsResponse lists the feeds.
type FeedsResponse struct {
	Offline bool       `json:"offline"`
	Feeds   []FeedInfo `json:"feeds"`
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func feedInfo(st feeds.Status) FeedInfo {
	fi := FeedInfo{
		Name: st.Source.Name, Title: st.Source.Title, URL: st.Source.URL, Attribution: st.Source.Attribution, State: st.State, Syncing: st.Syncing, Note: st.Note,
		IntervalS: int64(st.Source.Interval / time.Second), StaleAfter: int64(st.Source.StaleAfter / time.Second),
		LastAttempt: optTime(st.LastAttempt), LastSuccess: optTime(st.LastSuccess), LastChange: optTime(st.LastChange),
		SourceModified: optTime(st.SourceModified),
		Records:        st.Records, Dropped: st.Dropped, Releases: st.Releases, Size: st.Size, SHA256: st.SHA256,
		DataVersion: st.DataVersion, DataDate: st.DataDate,
	}
	if st.Failing() {
		fi.LastError, fi.LastErrorAt = st.LastError, optTime(st.LastErrorAt)
	}
	for _, r := range st.Releases {
		if since, frozen := st.Frozen(r); frozen {
			if fi.FrozenReleases == nil {
				fi.FrozenReleases = map[string]time.Time{}
			}
			fi.FrozenReleases[r] = since
		}
	}
	return fi
}

func (s *Server) listFeeds(w http.ResponseWriter, r *http.Request) {
	if s.feeds == nil {
		writeError(w, http.StatusServiceUnavailable, "this server does not sync feeds")
		return
	}
	sts, err := s.feeds.Status(r.Context())
	if err != nil {
		s.internalError(w, "feed status failed", err)
		return
	}
	resp := FeedsResponse{Offline: s.feeds.Offline(), Feeds: make([]FeedInfo, 0, len(sts))}
	for _, st := range sts {
		resp.Feeds = append(resp.Feeds, feedInfo(st))
	}
	writeJSON(w, http.StatusOK, resp)
}

// FeedSyncRequest starts a sync; no feeds means all. Force accepts an import
// that fails only the plausibility rules (audited).
type FeedSyncRequest struct {
	Feeds []string `json:"feeds"`
	Force bool     `json:"force"`
}

// FeedSyncResponse names the feeds whose sync started (others were already
// queued or running).
type FeedSyncResponse struct {
	Started []string `json:"started"`
}

func (s *Server) syncFeeds(w http.ResponseWriter, r *http.Request) {
	if s.feeds == nil {
		writeError(w, http.StatusServiceUnavailable, "this server does not sync feeds")
		return
	}
	var req FeedSyncRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Force && len(req.Feeds) == 0 {
		writeError(w, http.StatusBadRequest, "--force needs the feeds named explicitly")
		return
	}
	started, err := s.feeds.Start(req.Feeds, req.Force, callerFrom(r.Context()).principal.Actor())
	switch {
	case errors.Is(err, feeds.ErrUnknownFeed):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case errors.Is(err, feeds.ErrOffline):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.internalError(w, "start feed sync failed", err)
		return
	}
	if started == nil {
		started = []string{}
	}
	writeJSON(w, http.StatusAccepted, FeedSyncResponse{Started: started})
}

// bundleDeadline replaces the server's read and write timeouts for bundle
// transfers, which can be large.
const bundleDeadline = 30 * time.Minute

func extendDeadlines(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	at := time.Now().Add(bundleDeadline)
	_ = rc.SetReadDeadline(at)
	_ = rc.SetWriteDeadline(at)
}

// startWriter sends the response header with the first byte, so that an
// error before it can still become a JSON answer.
type startWriter struct {
	w       http.ResponseWriter
	start   func()
	started bool
}

func (sw *startWriter) Write(p []byte) (int, error) {
	if !sw.started {
		sw.started = true
		sw.start()
	}
	return sw.w.Write(p) //nolint:wrapcheck // the response writer's error as is
}

func (s *Server) exportFeeds(w http.ResponseWriter, r *http.Request) {
	if s.feeds == nil {
		writeError(w, http.StatusServiceUnavailable, "this server does not sync feeds")
		return
	}
	extendDeadlines(w)
	name := "provenum-feeds-" + time.Now().UTC().Format("20060102-150405") + ".tar"
	sw := &startWriter{w: w, start: func() {
		w.Header().Set("Content-Type", "application/x-tar")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.WriteHeader(http.StatusOK)
	}}
	m, err := s.feeds.ExportBundle(r.Context(), sw)
	switch {
	case err == nil:
	case sw.started:
		// Cut the connection: the client sees an incomplete bundle, which
		// fails verification, instead of a seemingly complete one.
		s.log.Error("feed bundle export failed", "err", err)
		panic(http.ErrAbortHandler)
	case errors.Is(err, feeds.ErrNothingToExport):
		reasons := make([]string, 0, len(m.Omitted))
		for _, o := range m.Omitted {
			reasons = append(reasons, o.Name+": "+o.Reason)
		}
		writeError(w, http.StatusConflict, fmt.Sprintf("%v (%s)", err, strings.Join(reasons, "; ")))
	default:
		s.internalError(w, "feed bundle export failed", err)
	}
}

func (s *Server) importFeeds(w http.ResponseWriter, r *http.Request) {
	if s.feeds == nil {
		writeError(w, http.StatusServiceUnavailable, "this server does not sync feeds")
		return
	}
	extendDeadlines(w)
	force := r.URL.Query().Get("force") == "true"
	res, err := s.feeds.ImportBundle(r.Context(), r.Body, force, callerFrom(r.Context()).principal.Actor())
	switch {
	case errors.Is(err, feeds.ErrBundle):
		writeError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		s.internalError(w, "feed bundle import failed", err)
	default:
		writeJSON(w, http.StatusOK, res)
	}
}
