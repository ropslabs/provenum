-- 0009: vulnerability findings (ARCHITECTURE §3, §5.3; ADR 0010).
--
-- Findings are computed by the matcher from an asset's components and the
-- current advisory data, never uploaded. One row per asset, scope, ecosystem,
-- source package and advisory; a closed finding reopens in the same row.

CREATE TABLE findings (
    id            INTEGER PRIMARY KEY,
    asset_id      TEXT NOT NULL REFERENCES assets (host_id) ON DELETE CASCADE,
    scope         INTEGER NOT NULL,        -- 0: the host; later a container workload
    ecosystem     TEXT NOT NULL,           -- e.g. 'Debian:bookworm'
    source        TEXT NOT NULL,           -- source package
    advisory      TEXT NOT NULL,           -- CVE-… or TEMP-…
    state         TEXT NOT NULL CHECK (state IN ('affected', 'fix_published', 'fix_available',
                      'remediated', 'advisory_removed', 'package_removed')),
    reasons       TEXT NOT NULL DEFAULT '[]', -- JSON array: why fix_published, why closed
    unconfirmed   TEXT NOT NULL DEFAULT '',   -- reason; '' = confirmed (ADR 0010)
    installed     TEXT NOT NULL DEFAULT '',   -- lowest installed source version that is affected
    fixed_version TEXT NOT NULL DEFAULT '',   -- '' = no fix in the distribution
    binaries      TEXT NOT NULL DEFAULT '[]', -- JSON array of the affected binary packages
    tracker_status TEXT NOT NULL DEFAULT '',
    urgency       TEXT NOT NULL DEFAULT '',
    nodsa         TEXT NOT NULL DEFAULT '',
    nodsa_reason  TEXT NOT NULL DEFAULT '',
    opened_at     INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    closed_at     INTEGER,                    -- NULL: open
    UNIQUE (asset_id, scope, ecosystem, source, advisory)
) STRICT;

CREATE INDEX findings_open ON findings (asset_id) WHERE closed_at IS NULL;
CREATE INDEX findings_advisory ON findings (advisory);

-- Every state change of a finding, including when it opens.
CREATE TABLE finding_events (
    id         INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    at         INTEGER NOT NULL,
    from_state TEXT NOT NULL,              -- '' when the finding opens
    to_state   TEXT NOT NULL,
    reasons    TEXT NOT NULL DEFAULT '[]'
) STRICT;

CREATE INDEX finding_events_finding ON finding_events (finding_id, at);

-- What the latest match of an asset was based on, and what it could not
-- cover (unknown is not absent: principle 8).
CREATE TABLE match_state (
    asset_id    TEXT PRIMARY KEY REFERENCES assets (host_id) ON DELETE CASCADE,
    computed_at INTEGER NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('matched', 'no_advisory_data', 'no_inventory')),
    ecosystem   TEXT NOT NULL DEFAULT '',
    feed_gen    INTEGER NOT NULL DEFAULT 0,
    gaps        TEXT NOT NULL DEFAULT '[]'  -- JSON array of plain-English gaps
) STRICT, WITHOUT ROWID;
