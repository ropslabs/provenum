-- 0018: action kind apt-sources (ADR 0010, decided 2026-12-08).
--
-- A host whose package sources keep a published fix from being
-- installable gets one apt-sources action per cause, the variant:
-- refresh (apt lists older than apt_lists_max_age), add-security (no
-- security repository), enable-esm (fix only via Ubuntu Pro, M3b).
-- SQLite cannot change a CHECK constraint, so the table is rebuilt;
-- nothing references it.
CREATE TABLE actions_new (
    id         TEXT PRIMARY KEY,
    key        TEXT NOT NULL UNIQUE,
    kind       TEXT NOT NULL CHECK (kind IN ('package-upgrade', 'service-restart', 'host-reboot', 'os-migration', 'apt-sources')),
    variant    TEXT NOT NULL DEFAULT '' CHECK (variant IN ('', 'refresh', 'add-security', 'enable-esm')),
    title      TEXT NOT NULL,
    priority   INTEGER NOT NULL CHECK (priority BETWEEN 0 AND 3),
    reasons    TEXT NOT NULL DEFAULT '[]', -- JSON array: why this priority
    impact     TEXT NOT NULL DEFAULT '[]', -- JSON array: restarts, reboots it causes
    closes     INTEGER NOT NULL DEFAULT 0, -- advisories it closes ...
    advisories INTEGER NOT NULL DEFAULT 0, -- ... of those open on its targets
    in_use     INTEGER NOT NULL DEFAULT 0, -- targets where it is in use (order within a priority)
    targets    TEXT NOT NULL DEFAULT '[]', -- JSON array of {host_id, priority, findings, detail}
    status     TEXT NOT NULL CHECK (status IN ('open', 'closed')),
    opened_at  INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    closed_at  INTEGER,                    -- NULL: open
    CHECK ((kind = 'apt-sources') = (variant <> ''))
) STRICT, WITHOUT ROWID;

INSERT INTO actions_new (id, key, kind, title, priority, reasons, impact, closes, advisories, in_use, targets,
                         status, opened_at, updated_at, closed_at)
SELECT id, key, kind, title, priority, reasons, impact, closes, advisories, in_use, targets,
       status, opened_at, updated_at, closed_at
FROM actions;

DROP TABLE actions;
ALTER TABLE actions_new RENAME TO actions;
CREATE INDEX actions_open ON actions (priority) WHERE status = 'open';
