-- 0025: the operator's watchlist (M4 step 2.2, ADR 0015): CVEs, packages
-- and image reference patterns an operator watches. A watched item with an
-- open finding is an alert (P1, P0 if in CISA KEV). Additions and removals
-- are in the audit log as well.
CREATE TABLE watchlist (
    id       INTEGER PRIMARY KEY,
    kind     TEXT NOT NULL CHECK (kind IN ('cve', 'package', 'image')),
    value    TEXT NOT NULL,
    added_by TEXT NOT NULL, -- the actor, as in the audit log
    added_at INTEGER NOT NULL,
    UNIQUE (kind, value)
) STRICT;
