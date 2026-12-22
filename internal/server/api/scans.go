package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ropslabs/provenum/internal/server/scan"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Scanner starts and reports scans (scan.Service).
type Scanner interface {
	Start(ctx context.Context, names []string, trigger string) (scan.Job, error)
	Job(id string) (scan.Job, bool)
}

// LastScan is the latest scan of a host.
type LastScan struct {
	Status     string    `json:"status"`
	Trigger    string    `json:"trigger"`
	FinishedAt time.Time `json:"finished_at"`
	Error      string    `json:"error,omitempty"`
	DurationMS int64     `json:"duration_ms"`
}

func lastScan(r store.ScanRun) *LastScan {
	return &LastScan{Status: r.Status, Trigger: r.Trigger, FinishedAt: r.FinishedAt, Error: r.Error, DurationMS: r.Duration.Milliseconds()}
}

func (s *Server) startScan(w http.ResponseWriter, r *http.Request) {
	if s.scans == nil {
		writeError(w, http.StatusServiceUnavailable, "this server does not run scans")
		return
	}
	var req struct {
		Hosts []string `json:"hosts"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if hostSetupOnly(r) && len(req.Hosts) == 0 {
		writeError(w, http.StatusForbidden, "a web UI session scans named hosts only")
		return
	}
	job, err := s.scans.Start(r.Context(), req.Hosts, "manual")
	if errors.Is(err, scan.ErrUnknownHost) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		s.internalError(w, "start scan failed", err)
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	if s.scans == nil {
		writeError(w, http.StatusServiceUnavailable, "this server does not run scans")
		return
	}
	job, ok := s.scans.Job(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "no such scan (scans are kept in memory until the server restarts)")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

// getSnapshot returns the latest snapshot of a host as it was received.
func (s *Server) getSnapshot(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hostByName(w, r)
	if !ok {
		return
	}
	snap, err := s.store.LatestSnapshot(r.Context(), h.ID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no snapshot of "+h.Name+" yet")
		return
	}
	if err != nil {
		s.internalError(w, "read snapshot failed", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Last-Modified", snap.ReceivedAt.Format(http.TimeFormat))
	_, _ = w.Write(snap.JSON)
}
