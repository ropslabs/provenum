package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Kinds of watchlist entries (ADR 0015).
const (
	WatchCVE     = "cve"     // a CVE ID
	WatchPackage = "package" // a source or binary package name, or a pattern
	WatchImage   = "image"   // an image reference pattern
)

// WatchEntry is one item on the operator's watchlist.
type WatchEntry struct {
	ID      int64
	Kind    string
	Value   string
	AddedBy string // the actor, as in the audit log
	AddedAt time.Time
}

// AddWatch implements Store.
func (s *SQLite) AddWatch(ctx context.Context, e WatchEntry, audit func(WatchEntry) AuditEntry) (WatchEntry, error) {
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM watchlist WHERE kind = ? AND value = ?", e.Kind, e.Value).Scan(&n); err != nil {
			return fmt.Errorf("add to watchlist: %w", err)
		}
		if n > 0 {
			return fmt.Errorf("%s %s: %w", e.Kind, e.Value, ErrExists)
		}
		res, err := tx.ExecContext(ctx, "INSERT INTO watchlist (kind, value, added_by, added_at) VALUES (?, ?, ?, ?)",
			e.Kind, e.Value, e.AddedBy, e.AddedAt.Unix())
		if err != nil {
			return fmt.Errorf("add to watchlist: %w", err)
		}
		if e.ID, err = res.LastInsertId(); err != nil {
			return fmt.Errorf("add to watchlist: %w", err)
		}
		return insertAudit(ctx, tx, audit(e))
	})
	if err != nil {
		return WatchEntry{}, err
	}
	return e, nil
}

// Watchlist implements Store.
func (s *SQLite) Watchlist(ctx context.Context) ([]WatchEntry, error) {
	rows, err := s.r.QueryContext(ctx, "SELECT id, kind, value, added_by, added_at FROM watchlist ORDER BY id")
	if err != nil {
		return nil, fmt.Errorf("watchlist: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []WatchEntry
	for rows.Next() {
		var e WatchEntry
		var at int64
		if err := rows.Scan(&e.ID, &e.Kind, &e.Value, &e.AddedBy, &at); err != nil {
			return nil, fmt.Errorf("watchlist: %w", err)
		}
		e.AddedAt = time.Unix(at, 0).UTC()
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("watchlist: %w", err)
	}
	return out, nil
}

// RemoveWatch implements Store.
func (s *SQLite) RemoveWatch(ctx context.Context, id int64, audit func(WatchEntry) AuditEntry) (WatchEntry, error) {
	var e WatchEntry
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var at int64
		err := tx.QueryRowContext(ctx, "SELECT id, kind, value, added_by, added_at FROM watchlist WHERE id = ?", id).
			Scan(&e.ID, &e.Kind, &e.Value, &e.AddedBy, &at)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("watchlist entry %d: %w", id, ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("remove from watchlist: %w", err)
		}
		e.AddedAt = time.Unix(at, 0).UTC()
		if _, err := tx.ExecContext(ctx, "DELETE FROM watchlist WHERE id = ?", id); err != nil {
			return fmt.Errorf("remove from watchlist: %w", err)
		}
		return insertAudit(ctx, tx, audit(e))
	})
	if err != nil {
		return WatchEntry{}, err
	}
	return e, nil
}
