-- 0020: Debian's list of source packages with limited or ended security
-- support (debian-security-support, ADR 0009), one row per line of a
-- release's list. seq keeps the file order: the first matching line decides.
CREATE TABLE feed_security_support (
    gen          INTEGER NOT NULL,
    release      TEXT NOT NULL,     -- Debian major version, e.g. '12'
    seq          INTEGER NOT NULL,  -- line order within the release's list
    pattern      TEXT NOT NULL,     -- source package name or regular expression
    status       TEXT NOT NULL,     -- non-supported, limited or supported
    last_version TEXT NOT NULL,     -- non-supported: last version with support
    ends         TEXT NOT NULL,     -- non-supported: YYYY-MM-DD, or '' if not stated
    details      TEXT NOT NULL,
    UNIQUE (gen, release, seq)
) STRICT;
