package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const hostCols = "id, name, address, port, ssh_user, mode, labels, host_key, offered_keys, key_status, key_error, created_at, updated_at, archived_at"

func scanHost(row scanner) (Host, error) {
	var h Host
	var mode, labels, offered, status string
	var key sql.NullString
	var created, updated int64
	var archived sql.NullInt64
	if err := row.Scan(&h.ID, &h.Name, &h.Address, &h.Port, &h.User, &mode, &labels, &key, &offered,
		&status, &h.KeyError, &created, &updated, &archived); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Host{}, ErrNotFound
		}
		return Host{}, fmt.Errorf("read host: %w", err)
	}
	h.Mode, h.KeyStatus, h.HostKey = HostMode(mode), KeyStatus(status), key.String
	if err := json.Unmarshal([]byte(labels), &h.Labels); err != nil {
		return Host{}, fmt.Errorf("host %s labels: %w", h.Name, err)
	}
	if err := json.Unmarshal([]byte(offered), &h.OfferedKeys); err != nil {
		return Host{}, fmt.Errorf("host %s offered keys: %w", h.Name, err)
	}
	h.CreatedAt, h.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
	if archived.Valid {
		h.ArchivedAt = time.Unix(archived.Int64, 0).UTC()
	}
	return h, nil
}

func jsonList(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v) // []string always marshals
	return string(b)
}

// CreateHost implements Store.
func (s *SQLite) CreateHost(ctx context.Context, h Host, audit AuditEntry) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM hosts WHERE name = ?", h.Name).Scan(&n); err != nil {
			return fmt.Errorf("create host: %w", err)
		}
		if n > 0 {
			return fmt.Errorf("host %q: %w", h.Name, ErrExists)
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO hosts ("+hostCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			h.ID, h.Name, h.Address, h.Port, h.User, string(h.Mode), jsonList(h.Labels), nullString(h.HostKey),
			jsonList(h.OfferedKeys), string(h.KeyStatus), h.KeyError, h.CreatedAt.Unix(), h.UpdatedAt.Unix(), nullTime(h.ArchivedAt))
		if err != nil {
			return fmt.Errorf("create host: %w", err)
		}
		return insertAudit(ctx, tx, audit)
	})
}

// UpdateHost implements Store.
func (s *SQLite) UpdateHost(ctx context.Context, h Host, audit *AuditEntry) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE hosts SET name = ?, address = ?, port = ?, ssh_user = ?, mode = ?, labels = ?,
			host_key = ?, offered_keys = ?, key_status = ?, key_error = ?, updated_at = ? WHERE id = ?`,
			h.Name, h.Address, h.Port, h.User, string(h.Mode), jsonList(h.Labels), nullString(h.HostKey),
			jsonList(h.OfferedKeys), string(h.KeyStatus), h.KeyError, h.UpdatedAt.Unix(), h.ID)
		if err != nil {
			return fmt.Errorf("update host: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if audit != nil {
			return insertAudit(ctx, tx, *audit)
		}
		return nil
	})
}

// HostByName implements Store.
func (s *SQLite) HostByName(ctx context.Context, name string) (Host, error) {
	return scanHost(s.r.QueryRowContext(ctx, "SELECT "+hostCols+" FROM hosts WHERE name = ?", name))
}

// ListHosts implements Store.
func (s *SQLite) ListHosts(ctx context.Context) ([]Host, error) {
	rows, err := s.r.QueryContext(ctx, "SELECT "+hostCols+" FROM hosts ORDER BY name")
	if err != nil {
		return nil, fmt.Errorf("list hosts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list hosts: %w", err)
	}
	return out, nil
}

// ArchiveHost implements Store.
func (s *SQLite) ArchiveHost(ctx context.Context, name string, audit AuditEntry) (Host, error) {
	var h Host
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		if h, err = scanHost(tx.QueryRowContext(ctx, "SELECT "+hostCols+" FROM hosts WHERE name = ?", name)); err != nil {
			return err
		}
		if !h.ArchivedAt.IsZero() {
			return fmt.Errorf("host %s: %w", name, ErrArchived)
		}
		h.ArchivedAt = audit.At.UTC().Truncate(time.Second)
		if h.ArchivedAt.Unix() <= 0 { // no time given: a zero time would read as "not archived"
			h.ArchivedAt = time.Now().UTC().Truncate(time.Second)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE hosts SET archived_at = ? WHERE id = ?", h.ArchivedAt.Unix(), h.ID); err != nil {
			return fmt.Errorf("archive host: %w", err)
		}
		// An archived host uploads nothing: its ingest tokens end here.
		if _, err := tx.ExecContext(ctx, "UPDATE api_tokens SET revoked_at = ? WHERE host_id = ? AND revoked_at IS NULL",
			h.ArchivedAt.Unix(), h.ID); err != nil {
			return fmt.Errorf("archive host: revoke its tokens: %w", err)
		}
		return insertAudit(ctx, tx, audit)
	})
	return h, err
}

// RestoreHost implements Store.
func (s *SQLite) RestoreHost(ctx context.Context, name string, audit AuditEntry) (Host, error) {
	var h Host
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		if h, err = scanHost(tx.QueryRowContext(ctx, "SELECT "+hostCols+" FROM hosts WHERE name = ?", name)); err != nil {
			return err
		}
		if h.ArchivedAt.IsZero() {
			return fmt.Errorf("host %s: %w", name, ErrNotArchived)
		}
		h.ArchivedAt = time.Time{}
		if _, err := tx.ExecContext(ctx, "UPDATE hosts SET archived_at = NULL WHERE id = ?", h.ID); err != nil {
			return fmt.Errorf("restore host: %w", err)
		}
		return insertAudit(ctx, tx, audit)
	})
	return h, err
}

// PurgeHost implements Store.
func (s *SQLite) PurgeHost(ctx context.Context, name string, audit func(Purged) AuditEntry) (Purged, error) {
	var p Purged
	err := s.tx(ctx, func(tx *sql.Tx) error {
		h, err := scanHost(tx.QueryRowContext(ctx, "SELECT "+hostCols+" FROM hosts WHERE name = ?", name))
		if err != nil {
			return err
		}
		if h.ArchivedAt.IsZero() {
			return fmt.Errorf("host %s: %w", name, ErrNotArchived)
		}
		p.HostID = h.ID
		for _, c := range []struct {
			n     *int64
			query string
		}{
			{&p.JournalEntries, "SELECT count(*) FROM journal WHERE asset_id = ?"},
			{&p.Workloads, "SELECT count(*) FROM workloads WHERE asset_id = ?"},
			{&p.Components, "SELECT count(*) FROM components WHERE asset_id = ?"},
			{&p.ScanRuns, "SELECT count(*) FROM scan_runs WHERE host_id = ?"},
		} {
			if err := tx.QueryRowContext(ctx, c.query, h.ID).Scan(c.n); err != nil {
				return fmt.Errorf("purge host: %w", err)
			}
		}
		// Everything of the host goes with it (ON DELETE CASCADE); tokens
		// were revoked when it was archived, and stay as revoked records.
		if _, err := tx.ExecContext(ctx, "DELETE FROM hosts WHERE id = ?", h.ID); err != nil {
			return fmt.Errorf("purge host: %w", err)
		}
		return insertAudit(ctx, tx, audit(p))
	})
	return p, err
}

// DiscardHost implements Store. The checks and the delete are one
// transaction, so a scan or an upload cannot slip in between.
func (s *SQLite) DiscardHost(ctx context.Context, name string, audit AuditEntry) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		h, err := scanHost(tx.QueryRowContext(ctx, "SELECT "+hostCols+" FROM hosts WHERE name = ?", name))
		if err != nil {
			return err
		}
		refuse := func(why string) error {
			return fmt.Errorf("host %s: %w: %s", name, ErrNotDiscardable, why)
		}
		switch {
		case h.Archived():
			return refuse("it is archived")
		case h.Mode != ModeSSHInstalled:
			return refuse("it is not in SSH installed mode")
		case h.KeyStatus != KeyPending || h.HostKey != "":
			return refuse("its host key was confirmed")
		}
		// What would be lost with the host. The key was never confirmed, so
		// none of this should exist; each is still checked, as the record is
		// the only protection against deleting something that matters.
		for _, c := range []struct{ why, query string }{
			{"it was scanned", "SELECT count(*) FROM scan_runs WHERE host_id = ?"},
			{"it has a snapshot", "SELECT count(*) FROM snapshots WHERE host_id = ?"},
			{"it has an inventory", "SELECT count(*) FROM assets WHERE host_id = ?"},
			{"it has a token", "SELECT count(*) FROM api_tokens WHERE host_id = ?"},
		} {
			var n int64
			if err := tx.QueryRowContext(ctx, c.query, h.ID).Scan(&n); err != nil {
				return fmt.Errorf("discard host: %w", err)
			}
			if n > 0 {
				return refuse(c.why)
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM hosts WHERE id = ?", h.ID); err != nil {
			return fmt.Errorf("discard host: %w", err)
		}
		return insertAudit(ctx, tx, audit)
	})
}

// HostByID implements Store.
func (s *SQLite) HostByID(ctx context.Context, id string) (Host, error) {
	return scanHost(s.r.QueryRowContext(ctx, "SELECT "+hostCols+" FROM hosts WHERE id = ?", id))
}

// ReplaceIngestToken implements Store.
func (s *SQLite) ReplaceIngestToken(ctx context.Context, t Token, audit AuditEntry) (int, error) {
	var revoked int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE api_tokens SET revoked_at = ? WHERE host_id = ? AND kind = 'ingest' AND revoked_at IS NULL",
			t.CreatedAt.Unix(), t.HostID)
		if err != nil {
			return fmt.Errorf("revoke ingest tokens: %w", err)
		}
		if revoked, err = res.RowsAffected(); err != nil {
			return fmt.Errorf("revoke ingest tokens: %w", err)
		}
		if err := insertToken(ctx, tx, t); err != nil {
			return err
		}
		return insertAudit(ctx, tx, audit)
	})
	return int(revoked), err
}
