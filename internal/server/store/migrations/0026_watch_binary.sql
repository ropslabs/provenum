-- 0026: the watchlist works with source packages (decided 2026-12-14, ADR 0015):
-- a "package" entry names a source package or a pattern of source names, and
-- the new kind "binary" watches one binary package only. Until now a package
-- entry matched source and binary names alike. An exact entry that names a
-- binary package but no source package on any host becomes a binary entry,
-- so it keeps matching what it matched (libssl3 stays libssl3 and does not
-- start to watch all of openssl); everything else stays a package entry.
CREATE TABLE watchlist_new (
    id       INTEGER PRIMARY KEY,
    kind     TEXT NOT NULL CHECK (kind IN ('cve', 'package', 'binary', 'image')),
    value    TEXT NOT NULL,
    added_by TEXT NOT NULL, -- the actor, as in the audit log
    added_at INTEGER NOT NULL,
    UNIQUE (kind, value)
) STRICT;

INSERT INTO watchlist_new (id, kind, value, added_by, added_at)
SELECT w.id,
       CASE WHEN w.kind = 'package'
             AND w.value NOT GLOB '*[*?]*'
             AND NOT EXISTS (SELECT 1 FROM components c WHERE c.kind = 'deb' AND c.source_name = w.value)
             AND EXISTS (SELECT 1 FROM components c WHERE c.kind = 'deb' AND c.name = w.value)
            THEN 'binary' ELSE w.kind END,
       w.value, w.added_by, w.added_at
FROM watchlist w;

DROP TABLE watchlist;
ALTER TABLE watchlist_new RENAME TO watchlist;

-- Binary package names across hosts and containers: the watchlist resolves
-- a binary name to its source, and the where search (M4 step 2.4) looks
-- packages up by name.
CREATE INDEX components_name ON components (kind, name);
