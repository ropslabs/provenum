-- 0032: Canonical's OSV data for Ubuntu (ADR 0009, ROADMAP M3b).
--
-- One row per release, source package, advisory and archive: the standard
-- archive (pro = 0, ecosystem Ubuntu:<release>:LTS) or Ubuntu Pro's ESM
-- archives (pro = 1, ecosystem Ubuntu:Pro:<release>:LTS). Both can name the
-- same source and advisory. Generations work as in 0007: only
-- feed_state.gen of 'ubuntu-osv' is current.
--
-- About 2.85 million rows on 2026-12-18 for 20.04, 22.04, 24.04 and 26.04,
-- 95 % of them kernel sources (each kernel CVE for each kernel variant).
-- WITHOUT ROWID keeps the key in the table itself instead of a second copy
-- in an index: about 290 MB instead of 380 MB per generation (measured with
-- synthetic rows of the same shape).
CREATE TABLE feed_ubuntu (
    gen           INTEGER NOT NULL,
    release       TEXT NOT NULL,                       -- VERSION_ID: 20.04, 22.04, 24.04, 26.04
    source        TEXT NOT NULL,                       -- Ubuntu source package
    advisory      TEXT NOT NULL,                       -- CVE-…
    pro           INTEGER NOT NULL CHECK (pro IN (0, 1)), -- 1: Ubuntu Pro (ESM) ecosystem
    fixed_version TEXT NOT NULL,                       -- '' while unfixed
    priority      TEXT NOT NULL,                       -- Ubuntu priority: critical, high, medium, low, negligible; '' if none
    PRIMARY KEY (gen, release, source, advisory, pro)
) STRICT, WITHOUT ROWID;

-- The where search reads the rows of one CVE (M3b).
CREATE INDEX feed_ubuntu_advisory ON feed_ubuntu (advisory);
