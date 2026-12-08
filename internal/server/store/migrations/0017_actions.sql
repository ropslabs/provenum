-- 0017: actions (ARCHITECTURE §3, §5.4; ADR 0010).
--
-- findings.usage: whether the finding's packages are used on the host
-- (procmaps) and whether they hold privileged programs (collector
-- privileged); the basis of "not in use" downgrades.
ALTER TABLE findings ADD COLUMN usage TEXT NOT NULL DEFAULT '{}';

-- match_state.pending: what the host needs apart from its findings:
-- every service or process still using replaced files, and a pending
-- reboot (newer kernel installed, /run/reboot-required).
ALTER TABLE match_state ADD COLUMN pending TEXT NOT NULL DEFAULT '{}';

-- One row per action, keyed by its grouping key; the ID is derived from
-- the key, so an action keeps its ID while it is needed and when it
-- reopens. The set of hosts is never part of the key.
CREATE TABLE actions (
    id         TEXT PRIMARY KEY,
    key        TEXT NOT NULL UNIQUE,
    kind       TEXT NOT NULL CHECK (kind IN ('package-upgrade', 'service-restart', 'host-reboot', 'os-migration')),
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
    closed_at  INTEGER                     -- NULL: open
) STRICT, WITHOUT ROWID;

CREATE INDEX actions_open ON actions (priority) WHERE status = 'open';
