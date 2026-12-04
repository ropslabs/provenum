-- 0004: inventory from snapshots (ingest, ADR 0007): assets, workloads,
-- components, journal and coverage. All rows belong to a host and go with it.

CREATE TABLE assets (
    host_id           TEXT PRIMARY KEY REFERENCES hosts (id) ON DELETE CASCADE,
    hostname          TEXT NOT NULL DEFAULT '',
    machine_id        TEXT NOT NULL DEFAULT '', -- not unique: cloned VMs share it
    boot_id           TEXT NOT NULL DEFAULT '',
    arch              TEXT NOT NULL DEFAULT '',
    os_id             TEXT NOT NULL DEFAULT '',
    os_version_id     TEXT NOT NULL DEFAULT '',
    os_codename       TEXT NOT NULL DEFAULT '',
    os_pretty_name    TEXT NOT NULL DEFAULT '',
    kernel_running    TEXT NOT NULL DEFAULT '',
    kernel_newest     TEXT NOT NULL DEFAULT '',
    running_is_newest INTEGER CHECK (running_is_newest IN (0, 1)), -- NULL: unknown
    reboot_required   INTEGER NOT NULL DEFAULT 0 CHECK (reboot_required IN (0, 1)),
    collector_version TEXT NOT NULL DEFAULT '',
    collector_root    INTEGER NOT NULL DEFAULT 0 CHECK (collector_root IN (0, 1)),
    first_seen        INTEGER NOT NULL,
    last_seen         INTEGER NOT NULL  -- collected_at of the latest ingested snapshot
) STRICT;

CREATE INDEX assets_machine_id ON assets (machine_id) WHERE machine_id <> '';

-- A workload is a systemd unit (key: unit name) or a container (key:
-- runtime/container ID; a recreated container is a new workload).
CREATE TABLE workloads (
    id               INTEGER PRIMARY KEY,
    asset_id         TEXT NOT NULL REFERENCES assets (host_id) ON DELETE CASCADE,
    kind             TEXT NOT NULL CHECK (kind IN ('unit', 'container')),
    key              TEXT NOT NULL,
    name             TEXT NOT NULL,
    unit_type        TEXT NOT NULL DEFAULT '',
    state            TEXT NOT NULL DEFAULT '',
    sub_state        TEXT NOT NULL DEFAULT '',
    package          TEXT NOT NULL DEFAULT '', -- unit: owner of the ExecStart binary (name:arch)
    runtime          TEXT NOT NULL DEFAULT '',
    image            TEXT NOT NULL DEFAULT '',
    image_id         TEXT NOT NULL DEFAULT '',
    repo_digests     TEXT NOT NULL DEFAULT '[]', -- JSON array
    compose_project  TEXT NOT NULL DEFAULT '',
    compose_service  TEXT NOT NULL DEFAULT '',
    os_id            TEXT NOT NULL DEFAULT '', -- container OS
    os_version_id    TEXT NOT NULL DEFAULT '',
    inventory_status TEXT NOT NULL DEFAULT '', -- container: status of its package inventory
    inventory_error  TEXT NOT NULL DEFAULT '',
    first_seen       INTEGER NOT NULL, -- how current a workload is: see the coverage of its collector
    UNIQUE (asset_id, kind, key)
) STRICT;

-- Packages of the host (scope 0) or of a container workload (scope = its id).
-- scope is not a foreign key so that the host can be scope 0; ingest removes
-- a container's packages with the container.
CREATE TABLE components (
    asset_id       TEXT NOT NULL REFERENCES assets (host_id) ON DELETE CASCADE,
    scope          INTEGER NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('deb')),
    name           TEXT NOT NULL,
    arch           TEXT NOT NULL,
    version        TEXT NOT NULL,
    source_name    TEXT NOT NULL,
    source_version TEXT NOT NULL,
    status         TEXT NOT NULL,
    first_seen     INTEGER NOT NULL,
    PRIMARY KEY (asset_id, scope, kind, name, arch)
) STRICT, WITHOUT ROWID;

CREATE INDEX components_source ON components (kind, source_name);

CREATE TABLE journal (
    id          INTEGER PRIMARY KEY,
    asset_id    TEXT NOT NULL REFERENCES assets (host_id) ON DELETE CASCADE,
    observed_at INTEGER NOT NULL, -- collected_at of the snapshot that showed the change
    recorded_at INTEGER NOT NULL,
    subject     TEXT NOT NULL CHECK (subject IN ('package', 'unit', 'container', 'os', 'kernel')),
    workload    TEXT NOT NULL DEFAULT '', -- container name for container packages
    change      TEXT NOT NULL CHECK (change IN ('baseline', 'added', 'removed', 'changed')),
    name        TEXT NOT NULL,
    old_value   TEXT NOT NULL DEFAULT '',
    new_value   TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX journal_asset ON journal (asset_id, observed_at);
CREATE INDEX journal_name ON journal (name, observed_at);
CREATE INDEX journal_observed ON journal (observed_at);

-- What is known about each asset, per collector. "stale" is derived when
-- read: failures >= stale_after_runs.
CREATE TABLE coverage (
    asset_id     TEXT NOT NULL REFERENCES assets (host_id) ON DELETE CASCADE,
    collector    TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('ok', 'failed', 'unsupported', 'skipped')),
    error        TEXT NOT NULL DEFAULT '',
    warnings     INTEGER NOT NULL DEFAULT 0,
    last_run     INTEGER NOT NULL,
    last_success INTEGER,          -- NULL: never succeeded
    failures     INTEGER NOT NULL DEFAULT 0, -- consecutive failed runs
    hash         BLOB,             -- of the section last ingested from an ok run
    PRIMARY KEY (asset_id, collector)
) STRICT, WITHOUT ROWID;
