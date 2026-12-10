package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Session is a password login in the web UI. The cookie carries a random
// secret; only its SHA-256 is stored.
type Session struct {
	ID         string
	SecretHash []byte
	UserID     string
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

// CreateSession implements Store. Expired sessions are deleted with it.
func (s *SQLite) CreateSession(ctx context.Context, se Session) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at <= ?", se.CreatedAt.Unix()); err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO sessions (id, secret_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
		se.ID, se.SecretHash, se.UserID, se.CreatedAt.Unix(), se.ExpiresAt.Unix()); err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	return nil
}

// SessionByHash implements Store. It returns expired sessions too: the
// caller decides.
func (s *SQLite) SessionByHash(ctx context.Context, hash []byte) (Session, error) {
	var se Session
	var created, expires int64
	err := s.r.QueryRowContext(ctx, "SELECT id, secret_hash, user_id, created_at, expires_at FROM sessions WHERE secret_hash = ?", hash).
		Scan(&se.ID, &se.SecretHash, &se.UserID, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("read session: %w", err)
	}
	se.CreatedAt = time.Unix(created, 0).UTC()
	se.ExpiresAt = time.Unix(expires, 0).UTC()
	return se, nil
}

// DeleteSession implements Store; deleting a session that is gone is not
// an error.
func (s *SQLite) DeleteSession(ctx context.Context, id string) error {
	if _, err := s.w.ExecContext(ctx, "DELETE FROM sessions WHERE id = ?", id); err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}
