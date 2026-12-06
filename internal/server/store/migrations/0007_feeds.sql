-- 0007: feeds (ADR 0011).
--
-- Every import of a feed writes a new generation of rows next to the current
-- one. feed_state.gen names the current generation; switching it after the
-- import has been checked is the atomic swap. Rows of any other generation
-- are an import in progress or leftovers of a rejected one: they are never
-- read and are removed before the next import.

CREATE TABLE feed_state (
    name            TEXT PRIMARY KEY,
    gen             INTEGER NOT NULL DEFAULT 0, -- current generation; 0: no data yet
    last_attempt    INTEGER NOT NULL DEFAULT 0,
    last_success    INTEGER NOT NULL DEFAULT 0, -- data confirmed current (imported, or unchanged at the source)
    last_change     INTEGER NOT NULL DEFAULT 0, -- current generation imported
    last_error      TEXT NOT NULL DEFAULT '',
    last_error_at   INTEGER NOT NULL DEFAULT 0,
    -- of the current generation's download:
    etag            TEXT NOT NULL DEFAULT '',
    source_modified INTEGER NOT NULL DEFAULT 0, -- Last-Modified sent by the source
    sha256          TEXT NOT NULL DEFAULT '',   -- of the bytes as downloaded
    encoding        TEXT NOT NULL DEFAULT '' CHECK (encoding IN ('', 'gzip')),
    size            INTEGER NOT NULL DEFAULT 0, -- bytes as downloaded
    records         INTEGER NOT NULL DEFAULT 0,
    dropped         INTEGER NOT NULL DEFAULT 0, -- invalid records skipped
    releases        TEXT NOT NULL DEFAULT '[]'  -- JSON array: distribution releases in the data
) STRICT;

-- Feed tables are rowid tables, so that old generations can be removed in
-- small batches. Their unique key starts with gen.

-- CISA Known Exploited Vulnerabilities (CC0).
CREATE TABLE feed_kev (
    gen        INTEGER NOT NULL,
    cve        TEXT NOT NULL,
    date_added TEXT NOT NULL,          -- YYYY-MM-DD
    due_date   TEXT NOT NULL,          -- YYYY-MM-DD or ''
    ransomware INTEGER NOT NULL,       -- 1: known use in ransomware campaigns
    vendor     TEXT NOT NULL,
    product    TEXT NOT NULL,
    name       TEXT NOT NULL,
    UNIQUE (gen, cve)
) STRICT;
