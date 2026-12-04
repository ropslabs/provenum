-- 0003: scan runs and the latest snapshot of each host. Ingest (inventory
-- tables, journal, coverage) builds on these.

CREATE TABLE scan_runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id     TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
    trigger     TEXT NOT NULL CHECK (trigger IN ('manual', 'schedule')),
    started_at  INTEGER NOT NULL,
    finished_at INTEGER NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('ok', 'failed')),
    error       TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL
) STRICT;

CREATE INDEX scan_runs_host ON scan_runs (host_id, id);

CREATE TABLE snapshots (
    host_id      TEXT PRIMARY KEY REFERENCES hosts (id) ON DELETE CASCADE,
    collected_at INTEGER NOT NULL,
    received_at  INTEGER NOT NULL,
    size         INTEGER NOT NULL,        -- bytes of JSON
    data         BLOB NOT NULL            -- gzip-compressed JSON
) STRICT;
