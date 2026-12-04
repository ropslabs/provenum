package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"
)

// maxSnapshotJSON bounds a stored snapshot when it is read back.
const maxSnapshotJSON = 512 << 20

// RecordScan implements Store.
func (s *SQLite) RecordScan(ctx context.Context, run ScanRun, snap *Snapshot) error {
	var data []byte
	if snap != nil {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(snap.JSON); err != nil {
			return fmt.Errorf("compress snapshot: %w", err)
		}
		if err := zw.Close(); err != nil {
			return fmt.Errorf("compress snapshot: %w", err)
		}
		data = buf.Bytes()
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO scan_runs (host_id, trigger, started_at, finished_at, status, error, duration_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, run.HostID, run.Trigger, run.StartedAt.Unix(), run.FinishedAt.Unix(),
			run.Status, run.Error, run.Duration.Milliseconds())
		if err != nil {
			return fmt.Errorf("record scan: %w", err)
		}
		if snap == nil {
			return nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO snapshots (host_id, collected_at, received_at, size, data) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (host_id) DO UPDATE SET collected_at = excluded.collected_at, received_at = excluded.received_at,
			size = excluded.size, data = excluded.data`,
			snap.HostID, snap.CollectedAt.Unix(), snap.ReceivedAt.Unix(), len(snap.JSON), data)
		if err != nil {
			return fmt.Errorf("store snapshot: %w", err)
		}
		return nil
	})
}

// LastScans implements Store.
func (s *SQLite) LastScans(ctx context.Context) (map[string]ScanRun, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, host_id, trigger, started_at, finished_at, status, error, duration_ms
		FROM scan_runs WHERE id IN (SELECT max(id) FROM scan_runs GROUP BY host_id)`)
	if err != nil {
		return nil, fmt.Errorf("last scans: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]ScanRun{}
	for rows.Next() {
		var r ScanRun
		var started, finished, ms int64
		if err := rows.Scan(&r.ID, &r.HostID, &r.Trigger, &started, &finished, &r.Status, &r.Error, &ms); err != nil {
			return nil, fmt.Errorf("last scans: %w", err)
		}
		r.StartedAt, r.FinishedAt = time.Unix(started, 0).UTC(), time.Unix(finished, 0).UTC()
		r.Duration = time.Duration(ms) * time.Millisecond
		out[r.HostID] = r
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("last scans: %w", err)
	}
	return out, nil
}

// LatestSnapshot implements Store.
func (s *SQLite) LatestSnapshot(ctx context.Context, hostID string) (Snapshot, error) {
	var snap Snapshot
	var collected, received int64
	var data []byte
	err := s.r.QueryRowContext(ctx, "SELECT host_id, collected_at, received_at, data FROM snapshots WHERE host_id = ?", hostID).
		Scan(&snap.HostID, &collected, &received, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return Snapshot{}, ErrNotFound
	}
	if err != nil {
		return Snapshot{}, fmt.Errorf("read snapshot: %w", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return Snapshot{}, fmt.Errorf("read snapshot: %w", err)
	}
	// Read one byte more than allowed: a cut-off snapshot must fail, not
	// arrive as shorter (invalid or, worse, smaller) data.
	snap.JSON, err = io.ReadAll(io.LimitReader(zr, maxSnapshotJSON+1))
	if err != nil {
		return Snapshot{}, fmt.Errorf("read snapshot: %w", err)
	}
	if len(snap.JSON) > maxSnapshotJSON {
		return Snapshot{}, fmt.Errorf("read snapshot: larger than %d bytes", maxSnapshotJSON)
	}
	snap.CollectedAt, snap.ReceivedAt = time.Unix(collected, 0).UTC(), time.Unix(received, 0).UTC()
	return snap, nil
}

// PruneScanRuns implements Store.
func (s *SQLite) PruneScanRuns(ctx context.Context, hostID string, before time.Time) (int64, error) {
	var n int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM scan_runs WHERE host_id = ? AND started_at < ?
			AND id < (SELECT max(id) FROM scan_runs WHERE host_id = ?)`, hostID, before.Unix(), hostID)
		if err != nil {
			return fmt.Errorf("prune scan runs: %w", err)
		}
		n, err = res.RowsAffected()
		if err != nil {
			return fmt.Errorf("prune scan runs: %w", err)
		}
		return nil
	})
	return n, err
}
