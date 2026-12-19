-- 0032: Canonical's OSV data for Ubuntu (ADR 0009, ROADMAP M3b).
--
-- Generations work as in 0007: only feed_state.gen of 'ubuntu-osv' is
-- current, in both tables. pro = 0: the standard archive (ecosystem
-- Ubuntu:<release>:LTS); pro = 1: Ubuntu Pro's ESM archives
-- (Ubuntu:Pro:<release>:LTS). Both can name the same advisory.
--
-- Kernel sources (those building a linux-image-* package: linux,
-- linux-aws, linux-hwe-6.8, …) are kept apart, one row per release,
-- advisory and archive with all their variants (option B, decided
-- 2026-12-19): on 2026-12-18 the kernel gave 2.72 million of 2.84 million
-- rows, one per kernel CVE and variant (up to 54 variants per release),
-- and stored like that the feed took 600 MB and 7 to 8 minutes per import
-- (docs/benchmarks.md).

-- Every source package that is not a kernel: one row per release, source,
-- advisory and archive (119,739 rows on 2026-12-18).
CREATE TABLE feed_ubuntu (
    gen           INTEGER NOT NULL,
    release       TEXT NOT NULL,                          -- VERSION_ID: 20.04, 22.04, 24.04, 26.04
    source        TEXT NOT NULL,                          -- Ubuntu source package
    advisory      TEXT NOT NULL,                          -- CVE-…
    pro           INTEGER NOT NULL CHECK (pro IN (0, 1)),
    fixed_version TEXT NOT NULL,                          -- '' while unfixed
    priority      TEXT NOT NULL,                          -- Ubuntu priority: critical, high, medium, low, negligible; '' if none
    PRIMARY KEY (gen, release, source, advisory, pro)
) STRICT, WITHOUT ROWID;

-- The where search reads the rows of one CVE (M3b).
CREATE INDEX feed_ubuntu_advisory ON feed_ubuntu (advisory);

-- The kernel: one row per release, advisory and archive (88,902 rows on
-- 2026-12-18). variants is a JSON object of every kernel source Canonical
-- lists for the advisory, sorted: {"linux": ["6.8.0-90.91"],
-- "linux-aws": ["", "low"]}, each [fixed version ('' while unfixed)] or
-- [fixed version, priority override]. A variant missing from the object has
-- no data for the advisory: unknown, never "not affected" (decided
-- 2026-12-19).
-- A rowid table: its rows average about 1.4 KB, too large for WITHOUT ROWID
-- (189 MB per generation measured that way, see docs/benchmarks.md).
CREATE TABLE feed_ubuntu_kernel (
    gen      INTEGER NOT NULL,
    release  TEXT NOT NULL,
    advisory TEXT NOT NULL,
    pro      INTEGER NOT NULL CHECK (pro IN (0, 1)),
    priority TEXT NOT NULL,                               -- Ubuntu priority of the advisory; '' if none
    variants TEXT NOT NULL CHECK (json_valid(variants)),
    UNIQUE (gen, release, advisory, pro)
) STRICT;
