-- 0022: web UI sessions (M4). A session is a password login in a browser;
-- the cookie carries a random secret, the table only its SHA-256.
CREATE TABLE sessions (
    id          TEXT PRIMARY KEY,               -- names the session in logs and the audit log
    secret_hash BLOB NOT NULL UNIQUE,
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
) STRICT;

CREATE INDEX sessions_expires ON sessions (expires_at);
