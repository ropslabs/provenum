-- 0006: archived hosts, and snapshots ordered by the server's receipt time
-- (ADR 0007, amended).
--
-- An archived host is no longer collected and accepts no uploads. Its
-- inventory and journal stay until it is purged.
ALTER TABLE hosts ADD COLUMN archived_at INTEGER; -- NULL: active

-- From now on assets.last_seen, coverage times and journal.observed_at are
-- the server's receipt time of the snapshot. The host's own clock is kept
-- for plausibility only: collected_at as the host reported it, and
-- clock_skew = collected_at - receipt time, in seconds.
ALTER TABLE assets ADD COLUMN collected_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE assets ADD COLUMN clock_skew INTEGER NOT NULL DEFAULT 0;
-- sha256 of the raw snapshot last ingested: the same snapshot sent twice
-- is recognised and changes nothing.
ALTER TABLE assets ADD COLUMN snapshot_hash BLOB;

UPDATE assets SET collected_at = last_seen;
