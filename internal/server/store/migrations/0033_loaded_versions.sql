-- 0033: versions of host packages kept for a restart (ADR 0013 amendment,
-- 2026-12-10).
--
-- After an upgrade, a running process keeps the replaced files loaded. A
-- row keeps the **oldest** version whose files are still loaded, per binary
-- package of the host: a newer version installed in between does not
-- replace it while the process keeps running (u1 → u2 → u3 with a service
-- running since u1 keeps u1). Ingest writes the rows: a row starts when a
-- scan shows a new version of a package whose replaced files a host process
-- maps (procmaps), and goes when no host process maps them any more or the
-- package is removed. While procmaps cannot tell, rows stay and a new
-- version starts one (unknown is not absent). The host's first scan starts
-- none: the version before is unknown. The matcher opens the advisories of
-- the kept version that the installed one fixes, with "restart needed".
CREATE TABLE loaded_versions (
    asset_id       TEXT NOT NULL REFERENCES assets (host_id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    arch           TEXT NOT NULL,
    version        TEXT NOT NULL,
    source_name    TEXT NOT NULL,
    source_version TEXT NOT NULL,
    replaced_at    INTEGER NOT NULL, -- receipt time of the snapshot that first showed a newer version
    PRIMARY KEY (asset_id, name, arch)
) STRICT, WITHOUT ROWID;
