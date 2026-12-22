package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver "sqlite" (no cgo)
)

//go:embed migrations/*.sql
var migrations embed.FS

// SQLite implements Store on a SQLite database in WAL mode. Writes go through
// a single connection, so they are serialised in the process and never fail
// with SQLITE_BUSY against each other; reads use a separate read-only pool.
type SQLite struct {
	w *sql.DB // exactly one connection: the single writer
	r *sql.DB // read-only pool
}

var _ Store = (*SQLite)(nil)

// OpenSQLite opens (creating it with mode 0600 if needed) and migrates the
// database at path.
func OpenSQLite(ctx context.Context, path string) (*SQLite, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("database path: %w", err)
	}
	// SQLite creates the -wal and -shm files with the mode of the main file.
	f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	_ = f.Close()

	pragmas := []string{"busy_timeout(10000)", "journal_mode(WAL)", "foreign_keys(1)", "synchronous(NORMAL)"}
	w, err := sql.Open("sqlite", dsn(abs, pragmas, "immediate"))
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	w.SetMaxOpenConns(1)
	w.SetConnMaxIdleTime(0)
	r, err := sql.Open("sqlite", dsn(abs, append(pragmas, "query_only(1)"), ""))
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	r.SetMaxOpenConns(4)
	s := &SQLite{w: w, r: r}
	if err := s.migrate(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func dsn(path string, pragmas []string, txlock string) string {
	q := url.Values{}
	for _, p := range pragmas {
		q.Add("_pragma", p)
	}
	if txlock != "" {
		q.Set("_txlock", txlock) // BEGIN IMMEDIATE: take the write lock up front
	}
	return (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String()
}

// Close implements Store.
func (s *SQLite) Close() error {
	return errors.Join(s.r.Close(), s.w.Close())
}

// Ping implements Store.
func (s *SQLite) Ping(ctx context.Context) error {
	var one int
	if err := s.r.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	return nil
}

// migrate applies the embedded migrations that are not yet applied, each in
// its own transaction. A database written by a newer provenum is refused.
func (s *SQLite) migrate(ctx context.Context) error {
	if _, err := s.w.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL) STRICT`); err != nil {
		return fmt.Errorf("migrations table: %w", err)
	}
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return fmt.Errorf("list migrations: %w", err)
	}
	type migration struct {
		version int
		name    string
	}
	var ms []migration
	for _, f := range files {
		base := filepath.Base(f)
		num, _, _ := strings.Cut(base, "_")
		v, err := strconv.Atoi(num)
		if err != nil || v <= 0 {
			return fmt.Errorf("migration %s: name must start with a positive number", base)
		}
		ms = append(ms, migration{v, f})
	}
	slices.SortFunc(ms, func(a, b migration) int { return a.version - b.version })

	var current int
	if err := s.w.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&current); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if latest := ms[len(ms)-1].version; current > latest {
		return fmt.Errorf("database schema version %d is newer than this provenum supports (%d); use a newer provenum", current, latest)
	}
	for _, m := range ms {
		if m.version <= current {
			continue
		}
		body, err := migrations.ReadFile(m.name)
		if err != nil {
			return fmt.Errorf("read %s: %w", m.name, err)
		}
		err = s.tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				return fmt.Errorf("run: %w", err)
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)", m.version, time.Now().Unix()); err != nil {
				return fmt.Errorf("record: %w", err)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("apply %s: %w", filepath.Base(m.name), err)
		}
	}
	return nil
}

func (s *SQLite) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// Bootstrap implements Store.
func (s *SQLite) Bootstrap(ctx context.Context, b Bootstrap) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n); err != nil {
			return fmt.Errorf("count users: %w", err)
		}
		if n > 0 {
			return ErrAlreadyInitialised
		}
		u := b.Admin
		if _, err := tx.ExecContext(ctx, `INSERT INTO users (id, name, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?, ?)`,
			u.ID, u.Name, u.PasswordHash, u.IsAdmin, u.CreatedAt.Unix()); err != nil {
			return fmt.Errorf("create user: %w", err)
		}
		if err := insertToken(ctx, tx, b.Token); err != nil {
			return err
		}
		k := b.SSHKey
		if _, err := tx.ExecContext(ctx, `INSERT INTO ssh_keys (id, name, public_key, private_enc, created_at) VALUES (?, ?, ?, ?, ?)`,
			k.ID, k.Name, k.PublicKey, k.PrivateEnc, k.CreatedAt.Unix()); err != nil {
			return fmt.Errorf("store SSH key: %w", err)
		}
		for _, a := range b.Audit {
			if err := insertAudit(ctx, tx, a); err != nil {
				return err
			}
		}
		return nil
	})
}

// Initialised implements Store.
func (s *SQLite) Initialised(ctx context.Context) (bool, error) {
	var n int
	if err := s.r.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		return false, fmt.Errorf("count users: %w", err)
	}
	return n > 0, nil
}

const userCols = "id, name, password_hash, is_admin, created_at"

func scanUser(row *sql.Row) (User, error) {
	var u User
	var created int64
	if err := row.Scan(&u.ID, &u.Name, &u.PasswordHash, &u.IsAdmin, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("read user: %w", err)
	}
	u.CreatedAt = time.Unix(created, 0).UTC()
	return u, nil
}

// UserByID implements Store.
func (s *SQLite) UserByID(ctx context.Context, id string) (User, error) {
	return scanUser(s.r.QueryRowContext(ctx, "SELECT "+userCols+" FROM users WHERE id = ?", id))
}

// UserByName implements Store.
func (s *SQLite) UserByName(ctx context.Context, name string) (User, error) {
	return scanUser(s.r.QueryRowContext(ctx, "SELECT "+userCols+" FROM users WHERE name = ?", name))
}

func insertToken(ctx context.Context, tx *sql.Tx, t Token) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO api_tokens
		(id, name, kind, scopes, secret_hash, hint, user_id, host_id, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.Name, string(t.Kind), joinScopes(t.Scopes), t.SecretHash, t.Hint,
		nullString(t.UserID), nullString(t.HostID), t.CreatedAt.Unix(), nullTime(t.ExpiresAt))
	if err != nil {
		return fmt.Errorf("create token: %w", err)
	}
	return nil
}

// CreateToken implements Store.
func (s *SQLite) CreateToken(ctx context.Context, t Token, audit AuditEntry) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := insertToken(ctx, tx, t); err != nil {
			return err
		}
		return insertAudit(ctx, tx, audit)
	})
}

const tokenCols = "id, name, kind, scopes, secret_hash, hint, user_id, host_id, created_at, expires_at, last_used_at, revoked_at" //nolint:gosec // G101: column names, not a credential

type scanner interface{ Scan(dest ...any) error }

func scanToken(row scanner) (Token, error) {
	var t Token
	var kind, scopes string
	var userID, hostID sql.NullString
	var created int64
	var expires, used, revoked sql.NullInt64
	if err := row.Scan(&t.ID, &t.Name, &kind, &scopes, &t.SecretHash, &t.Hint, &userID, &hostID,
		&created, &expires, &used, &revoked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Token{}, ErrNotFound
		}
		return Token{}, fmt.Errorf("read token: %w", err)
	}
	t.Kind = TokenKind(kind)
	t.Scopes = strings.Fields(scopes)
	t.UserID, t.HostID = userID.String, hostID.String
	t.CreatedAt = time.Unix(created, 0).UTC()
	t.ExpiresAt, t.LastUsedAt, t.RevokedAt = fromNull(expires), fromNull(used), fromNull(revoked)
	return t, nil
}

// TokenByHash implements Store.
func (s *SQLite) TokenByHash(ctx context.Context, hash []byte) (Token, error) {
	return scanToken(s.r.QueryRowContext(ctx, "SELECT "+tokenCols+" FROM api_tokens WHERE secret_hash = ?", hash))
}

// ListTokens implements Store.
func (s *SQLite) ListTokens(ctx context.Context) ([]Token, error) {
	rows, err := s.r.QueryContext(ctx, "SELECT "+tokenCols+" FROM api_tokens ORDER BY created_at, id")
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	return out, nil
}

// RevokeToken implements Store. Revoking a revoked token changes nothing.
func (s *SQLite) RevokeToken(ctx context.Context, id string, at time.Time, audit AuditEntry) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", at.Unix(), id)
		if err != nil {
			return fmt.Errorf("revoke token: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var exists int
			err := tx.QueryRowContext(ctx, "SELECT 1 FROM api_tokens WHERE id = ?", id).Scan(&exists)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return fmt.Errorf("revoke token: %w", err)
			}
			return nil // already revoked
		}
		return insertAudit(ctx, tx, audit)
	})
}

// TouchToken implements Store.
func (s *SQLite) TouchToken(ctx context.Context, id string, at time.Time, interval time.Duration) error {
	_, err := s.w.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ?
		WHERE id = ? AND (last_used_at IS NULL OR last_used_at <= ?)`,
		at.Unix(), id, at.Add(-interval).Unix())
	if err != nil {
		return fmt.Errorf("touch token: %w", err)
	}
	return nil
}

// SSHKeyByName implements Store.
func (s *SQLite) SSHKeyByName(ctx context.Context, name string) (SSHKey, error) {
	var k SSHKey
	var created int64
	err := s.r.QueryRowContext(ctx, "SELECT id, name, public_key, private_enc, created_at FROM ssh_keys WHERE name = ?", name).
		Scan(&k.ID, &k.Name, &k.PublicKey, &k.PrivateEnc, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return SSHKey{}, ErrNotFound
	}
	if err != nil {
		return SSHKey{}, fmt.Errorf("read SSH key: %w", err)
	}
	k.CreatedAt = time.Unix(created, 0).UTC()
	return k, nil
}

func insertAudit(ctx context.Context, tx *sql.Tx, a AuditEntry) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO audit_log (at, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)",
		a.At.Unix(), a.Actor, a.Action, a.Target, a.Detail)
	if err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	return nil
}

// AppendAudit implements Store.
func (s *SQLite) AppendAudit(ctx context.Context, a AuditEntry) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return insertAudit(ctx, tx, a) })
}

// ListAudit implements Store: the newest entries first.
func (s *SQLite) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := s.r.QueryContext(ctx, "SELECT at, actor, action, target, detail FROM audit_log ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, fmt.Errorf("list audit log: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []AuditEntry
	for rows.Next() {
		var a AuditEntry
		var at int64
		if err := rows.Scan(&at, &a.Actor, &a.Action, &a.Target, &a.Detail); err != nil {
			return nil, fmt.Errorf("read audit log: %w", err)
		}
		a.At = time.Unix(at, 0).UTC()
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list audit log: %w", err)
	}
	return out, nil
}

func joinScopes(s []string) string {
	c := slices.Clone(s)
	slices.Sort(c)
	return strings.Join(slices.Compact(c), " ")
}

func nullString(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func nullTime(t time.Time) sql.NullInt64 {
	return sql.NullInt64{Int64: t.Unix(), Valid: !t.IsZero()}
}

func fromNull(n sql.NullInt64) time.Time {
	if !n.Valid {
		return time.Time{}
	}
	return time.Unix(n.Int64, 0).UTC()
}
