-- 0008: Debian Security Tracker data (ADR 0009, ADR 0011).
--
-- One row per source package, advisory and release, as in the tracker's
-- JSON export. Generations work as in 0007: only feed_state.gen of
-- 'debian-tracker' is current.

CREATE TABLE feed_debian (
    gen               INTEGER NOT NULL,
    release           TEXT NOT NULL,              -- codename: bookworm, trixie, forky, sid
    source            TEXT NOT NULL,              -- Debian source package
    advisory          TEXT NOT NULL,              -- CVE-… or TEMP-… (its own ID until Debian assigns a CVE)
    status            TEXT NOT NULL CHECK (status IN ('resolved', 'open', 'undetermined')),
    fixed_version     TEXT NOT NULL,              -- resolved: the fixed version, '0' = never affected; otherwise ''
    urgency           TEXT NOT NULL,              -- e.g. 'not yet assigned', 'unimportant', 'low', 'medium', 'high'
    nodsa             TEXT NOT NULL,              -- the tracker's no-dsa note, '' if none
    nodsa_reason      TEXT NOT NULL,              -- '' (no-dsa), 'postponed' or 'ignored'
    next_point_update INTEGER NOT NULL,           -- 1: the fix is scheduled for the next point release
    UNIQUE (gen, release, source, advisory)
) STRICT;
