-- 0027: the "where does it run?" search (M4 step 2.4, ADR 0015).
--
-- package_users: what uses a host's packages outside containers, from the
-- latest snapshot's procmaps section. The matcher writes it with the match
-- (it reads the snapshot anyway, and matches every host at server start).
-- match_state.usage_unknown says why the use is unknown ('' when known):
-- then no row does not mean "not in use" (principle 8).
CREATE TABLE package_users (
    asset_id TEXT NOT NULL REFERENCES assets (host_id) ON DELETE CASCADE,
    package  TEXT NOT NULL, -- binary package name, without the architecture
    used_by  TEXT NOT NULL, -- unit, process name or 'other processes'
    kind     TEXT NOT NULL CHECK (kind IN ('unit', 'process', 'other')),
    PRIMARY KEY (asset_id, package, used_by)
) STRICT, WITHOUT ROWID;

CREATE INDEX package_users_package ON package_users (package);
CREATE INDEX package_users_used_by ON package_users (used_by);

ALTER TABLE match_state ADD COLUMN usage_unknown TEXT NOT NULL DEFAULT 'use not recorded yet';

-- The search reads the open findings of a package's source on every host,
-- and the tracker rows of one CVE.
CREATE INDEX findings_open_source ON findings (source) WHERE closed_at IS NULL;
CREATE INDEX workloads_name ON workloads (kind, name);
CREATE INDEX feed_debian_advisory ON feed_debian (advisory);
