-- 0034: action kinds image-refresh and image-rebuild (ROADMAP M3b PR 7,
-- decided 2026-12-21): their targets are containers (targets[].container
-- next to host_id). The variant ubuntu-pro is image-rebuild's: rebuild
-- with Ubuntu Pro attached, or move to a newer base release, for fixes
-- only Ubuntu Pro has.
-- SQLite cannot change a CHECK constraint, so the table is rebuilt (as in
-- 0018); nothing references it.
CREATE TABLE actions_new (
    id         TEXT PRIMARY KEY,
    key        TEXT NOT NULL UNIQUE,
    kind       TEXT NOT NULL CHECK (kind IN ('package-upgrade', 'service-restart', 'host-reboot', 'os-migration', 'apt-sources',
                                             'image-refresh', 'image-rebuild')),
    variant    TEXT NOT NULL DEFAULT '' CHECK (variant IN ('', 'refresh', 'add-security', 'enable-esm', 'ubuntu-pro')),
    title      TEXT NOT NULL,
    priority   INTEGER NOT NULL CHECK (priority BETWEEN 0 AND 3),
    reasons    TEXT NOT NULL DEFAULT '[]', -- JSON array: why this priority
    impact     TEXT NOT NULL DEFAULT '[]', -- JSON array: restarts, reboots it causes
    closes     INTEGER NOT NULL DEFAULT 0, -- advisories it closes ...
    advisories INTEGER NOT NULL DEFAULT 0, -- ... of those open on its targets
    in_use     INTEGER NOT NULL DEFAULT 0, -- targets where it is in use (order within a priority)
    targets    TEXT NOT NULL DEFAULT '[]', -- JSON array of {host_id, container, priority, findings, detail, packages}
    status     TEXT NOT NULL CHECK (status IN ('open', 'closed')),
    opened_at  INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    closed_at  INTEGER,                    -- NULL: open
    hosts      TEXT NOT NULL DEFAULT '[]', -- JSON array: the targets' host IDs, in their order
    effect     TEXT NOT NULL DEFAULT '',
    not_closed TEXT NOT NULL DEFAULT '[]',
    CHECK ((kind = 'apt-sources') = (variant IN ('refresh', 'add-security', 'enable-esm'))),
    CHECK (variant <> 'ubuntu-pro' OR kind = 'image-rebuild')
) STRICT, WITHOUT ROWID;

INSERT INTO actions_new (id, key, kind, variant, title, priority, reasons, impact, closes, advisories, in_use, targets,
                         status, opened_at, updated_at, closed_at, hosts, effect, not_closed)
SELECT id, key, kind, variant, title, priority, reasons, impact, closes, advisories, in_use, targets,
       status, opened_at, updated_at, closed_at, hosts, effect, not_closed
FROM actions;

DROP TABLE actions;
ALTER TABLE actions_new RENAME TO actions;
CREATE INDEX actions_open ON actions (priority) WHERE status = 'open';
