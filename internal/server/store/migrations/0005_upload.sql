-- 0005: snapshots uploaded by hosts (upload provider) are recorded as scan
-- runs with trigger 'upload'. SQLite cannot change a CHECK constraint, so
-- scan_runs is rebuilt; nothing references it.

CREATE TABLE scan_runs_new (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id     TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
    trigger     TEXT NOT NULL CHECK (trigger IN ('manual', 'schedule', 'upload')),
    started_at  INTEGER NOT NULL,
    finished_at INTEGER NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('ok', 'failed')),
    error       TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL
) STRICT;

INSERT INTO scan_runs_new (id, host_id, trigger, started_at, finished_at, status, error, duration_ms)
    SELECT id, host_id, trigger, started_at, finished_at, status, error, duration_ms FROM scan_runs;

DROP TABLE scan_runs;
ALTER TABLE scan_runs_new RENAME TO scan_runs;
CREATE INDEX scan_runs_host ON scan_runs (host_id, id);
