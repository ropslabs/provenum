-- 0001: users, API tokens, SSH keys and the audit log.
-- Times are Unix seconds (UTC). IDs are random, URL-safe strings.

CREATE TABLE users (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,          -- argon2id, PHC string format
    is_admin      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
) STRICT;

CREATE TABLE api_tokens (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('user', 'ai', 'ingest')),
    scopes       TEXT NOT NULL,           -- space-separated, sorted
    secret_hash  BLOB NOT NULL UNIQUE,    -- SHA-256 of the full token; the token itself is never stored
    hint         TEXT NOT NULL,           -- first characters, to recognise a token in lists
    user_id      TEXT REFERENCES users (id) ON DELETE CASCADE,
    host_id      TEXT,                    -- ingest tokens: the only host they may submit for
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER,
    last_used_at INTEGER,
    revoked_at   INTEGER,
    CHECK (kind <> 'ai' OR instr(' ' || scopes || ' ', ' approve ') = 0),
    CHECK (kind <> 'ingest' OR (host_id IS NOT NULL AND scopes = 'ingest'))
) STRICT;

CREATE TABLE ssh_keys (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    public_key  TEXT NOT NULL,            -- authorized_keys format
    private_enc BLOB NOT NULL,            -- sealed with the server's master key
    created_at  INTEGER NOT NULL
) STRICT;

CREATE TABLE audit_log (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     INTEGER NOT NULL,
    actor  TEXT NOT NULL,                 -- "user:<name>", "token:<id>", "system"
    action TEXT NOT NULL,                 -- e.g. "token.create"
    target TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''       -- JSON object, never secrets
) STRICT;

CREATE INDEX audit_log_at ON audit_log (at);
