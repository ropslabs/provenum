package api

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/ingest"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Ingester turns a snapshot into inventory (ingest.Ingester).
type Ingester interface {
	Ingest(ctx context.Context, hostID string, raw []byte, received time.Time) (ingest.Summary, error)
	CollectFailed(ctx context.Context, hostID string, at time.Time, cause string) error
}

// maxSnapshotBytes bounds an uploaded snapshot, uncompressed and compressed;
// the same limit as over SSH.
const maxSnapshotBytes = 64 << 20

// createIngestToken creates a token that can only upload snapshots for this
// host, and revokes the host's previous ingest tokens.
func (s *Server) createIngestToken(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hostByName(w, r)
	if !ok {
		return
	}
	if h.Mode != store.ModeUpload {
		writeError(w, http.StatusConflict, h.Name+" is collected over SSH ("+string(h.Mode)+"); only upload hosts get ingest tokens")
		return
	}
	if h.Archived() {
		writeError(w, http.StatusConflict, h.Name+" is archived; restore it first with `"+s.cli+" hosts restore "+h.Name+"`")
		return
	}
	now := s.now()
	tok, secret, err := auth.NewToken(auth.NewTokenRequest{Name: "ingest " + h.Name, Kind: store.TokenIngest,
		Scopes: []auth.Scope{auth.ScopeIngest}, HostID: h.ID}, now)
	if err != nil {
		s.internalError(w, "create ingest token failed", err)
		return
	}
	audit := s.audit(r, "token.create", "token:"+tok.ID, map[string]any{"kind": tok.Kind, "host": h.Name, "replaces_previous": true})
	revoked, err := s.store.ReplaceIngestToken(r.Context(), tok, audit)
	if err != nil {
		s.internalError(w, "create ingest token failed", err)
		return
	}
	s.log.Info("ingest token created", "host", h.Name, "token", tok.ID, "revoked", revoked, "by", callerFrom(r.Context()).principal.Actor())
	writeJSON(w, http.StatusCreated, CreateTokenResponse{Token: tokenInfo(tok), Secret: secret})
}

// UploadResult answers a snapshot upload.
type UploadResult struct {
	Host string `json:"host"`
	ingest.Summary
}

// postSnapshot receives a snapshot from an upload host. The host is the one
// the ingest token is bound to; the snapshot cannot name another.
func (s *Server) postSnapshot(w http.ResponseWriter, r *http.Request) {
	p := callerFrom(r.Context()).principal
	if p.HostID == "" {
		writeError(w, http.StatusForbidden, "only a host's ingest token can upload snapshots")
		return
	}
	if s.ingest == nil {
		writeError(w, http.StatusServiceUnavailable, "this server does not accept snapshots")
		return
	}
	h, err := s.store.HostByID(r.Context(), p.HostID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusForbidden, "the host of this token no longer exists")
		return
	}
	if err != nil {
		s.internalError(w, "host lookup failed", err)
		return
	}
	if h.Mode != store.ModeUpload {
		writeError(w, http.StatusConflict, h.Name+" is collected over SSH; it does not upload snapshots")
		return
	}
	if h.Archived() { // its tokens were revoked when it was archived; be safe
		writeError(w, http.StatusForbidden, h.Name+" is archived and accepts no snapshots")
		return
	}

	release, ok := s.admitIngest(w, r, h.ID, h.Name)
	if !ok {
		return
	}
	defer release()
	raw, status, msg := readSnapshot(w, r)
	received := s.now().UTC()
	if status != 0 {
		writeError(w, status, msg)
		return
	}
	run := store.ScanRun{HostID: h.ID, Trigger: "upload", StartedAt: received, FinishedAt: received, Status: "ok"}
	ctx := context.WithoutCancel(r.Context()) // a dropped connection must not lose what was received
	sum, err := s.ingest.Ingest(ctx, h.ID, raw, received)
	var snap *store.Snapshot
	switch {
	case err == nil && sum.Duplicate:
		// A resent upload: the stored snapshot is the same, nothing changes.
		run.Error = "the same snapshot as the last one; nothing changed"
	case err == nil:
		snap = &store.Snapshot{HostID: h.ID, CollectedAt: sum.CollectedAt.UTC(), ReceivedAt: received, JSON: raw}
	case errors.Is(err, ingest.ErrInvalidSnapshot):
		run.Status, run.Error = "failed", err.Error()
		status, msg = http.StatusBadRequest, err.Error()
		if cerr := s.ingest.CollectFailed(ctx, h.ID, received, "the upload was not a valid snapshot"); cerr != nil {
			s.log.Error("record coverage failed", "host", h.Name, "err", cerr)
		}
	case errors.Is(err, ingest.ErrOlderSnapshot):
		run.Status, run.Error = "failed", err.Error()
		status, msg = http.StatusConflict, err.Error()+" (two uploads of this host at the same time?)"
	default:
		// Keep the raw snapshot so that it can be ingested again.
		run.Status, run.Error = "failed", "received, but not ingested: "+err.Error()
		status, msg = http.StatusInternalServerError, "the snapshot was stored but could not be ingested"
		snap = &store.Snapshot{HostID: h.ID, ReceivedAt: received, JSON: raw}
		s.log.Error("ingest failed", "host", h.Name, "err", err)
	}
	if rerr := s.store.RecordScan(ctx, run, snap); rerr != nil {
		s.internalError(w, "record upload failed", rerr)
		return
	}
	s.hostChanged(h.ID)
	if _, perr := s.store.PruneScanRuns(ctx, h.ID, received.Add(-s.scanHistory)); perr != nil {
		s.log.Error("prune scan history failed", "host", h.Name, "err", perr)
	}
	level := slog.LevelInfo
	if len(sum.Warnings) > 0 {
		level = slog.LevelWarn
	}
	s.log.Log(ctx, level, "snapshot uploaded", "host", h.Name, "bytes", len(raw), "status", run.Status, "changes", sum.Journal,
		"duplicate", sum.Duplicate, "err", run.Error, "warnings", sum.Warnings)
	if status != 0 {
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, UploadResult{Host: h.Name, Summary: sum})
}

// readSnapshot reads the request body, gzip-compressed or not, up to
// maxSnapshotBytes. Over the limit it fails; it never cuts data short.
func readSnapshot(w http.ResponseWriter, r *http.Request) ([]byte, int, string) {
	body := http.MaxBytesReader(w, r.Body, maxSnapshotBytes)
	var rd io.Reader = body
	switch enc := r.Header.Get("Content-Encoding"); enc {
	case "", "identity":
	case "gzip":
		gz, err := gzip.NewReader(body)
		if err != nil {
			return nil, http.StatusBadRequest, "Content-Encoding gzip, but the body is not gzip data"
		}
		defer func() { _ = gz.Close() }()
		rd = gz
	default:
		return nil, http.StatusUnsupportedMediaType, "Content-Encoding " + enc + ": send the snapshot as is or with gzip"
	}
	raw, err := io.ReadAll(io.LimitReader(rd, maxSnapshotBytes+1))
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		return nil, http.StatusRequestEntityTooLarge, fmt.Sprintf("the upload is larger than %d MiB", maxSnapshotBytes>>20)
	case err != nil:
		return nil, http.StatusBadRequest, "reading the upload failed: " + err.Error()
	case len(raw) > maxSnapshotBytes:
		return nil, http.StatusRequestEntityTooLarge, fmt.Sprintf("the snapshot is larger than %d MiB uncompressed", maxSnapshotBytes>>20)
	}
	return raw, 0, ""
}
