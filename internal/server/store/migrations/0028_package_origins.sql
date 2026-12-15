-- 0028: packages not from Debian (M4 step 2.5, ADR 0015 section 2).
--
-- feed_debian.repo_version: Debian's newest version of the source in the
-- release (its suite or its security suite), from the tracker's repository
-- versions. A package whose source version is newer is not Debian's.
ALTER TABLE feed_debian ADD COLUMN repo_version TEXT NOT NULL DEFAULT '';

-- The rows imported so far have no repository versions: the next sync
-- downloads the tracker again instead of keeping it as unchanged.
UPDATE feed_state SET etag = '', source_modified = 0, sha256 = '' WHERE name = 'debian-tracker';

-- package_origins: the installed packages that are not the release's own
-- (another repository, or Debian's backports), of the
-- host (scope 0) and of its containers (scope: the container's workload),
-- with the repository and how it was told. The matcher writes them with the
-- match; they are not matched with Debian's data. No row: Debian's, or not
-- assessed (see match_state).
CREATE TABLE package_origins (
    asset_id TEXT    NOT NULL REFERENCES assets (host_id) ON DELETE CASCADE,
    scope    INTEGER NOT NULL,
    name     TEXT    NOT NULL,
    arch     TEXT    NOT NULL,
    -- other: another repository; backports: Debian's backports (no security support)
    kind     TEXT    NOT NULL CHECK (kind IN ('other', 'backports')),
    origin   TEXT    NOT NULL, -- e.g. nginx, apt.postgresql.org, 'another repository'
    basis    TEXT    NOT NULL, -- e.g. 'version marker ~bookworm'
    PRIMARY KEY (asset_id, scope, name, arch)
) STRICT, WITHOUT ROWID;

CREATE INDEX package_origins_name ON package_origins (name);
