-- 0002: hosts the server collects from (configured records, managed via CLI,
-- import and later the UI). Inventory data from snapshots follows with ingest.

CREATE TABLE hosts (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,     -- inventory name, shown everywhere
    address      TEXT NOT NULL,            -- DNS name or IP the server connects to
    port         INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    ssh_user     TEXT NOT NULL,
    mode         TEXT NOT NULL CHECK (mode IN ('ssh-installed', 'ssh-temporary', 'upload')),
    labels       TEXT NOT NULL DEFAULT '[]', -- JSON array of strings (e.g. Ansible groups)
    host_key     TEXT,                     -- confirmed SSH host key, authorized_keys format
    offered_keys TEXT NOT NULL DEFAULT '[]', -- JSON array: keys seen at the last key scan or mismatch
    key_status   TEXT NOT NULL CHECK (key_status IN ('confirmed', 'pending_host_key', 'host_key_mismatch', 'none')),
    key_error    TEXT NOT NULL DEFAULT '', -- why the last key scan failed
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    -- Only a confirmed key is ever trusted; a mismatch keeps the old one.
    CHECK ((key_status IN ('confirmed', 'host_key_mismatch')) = (host_key IS NOT NULL)),
    -- Upload hosts are never contacted over SSH.
    CHECK ((mode = 'upload') = (key_status = 'none'))
) STRICT;
