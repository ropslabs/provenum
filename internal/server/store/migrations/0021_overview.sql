-- 0021: actions and the summary read findings per source package, and the
-- summary is stored (ADR 0013, amendment of 2026-12-10).
--
-- findings_open_group: the open findings of one (ecosystem, source) on
-- every host, host by host, without sorting the whole table.
-- closed_at is always NULL here; as a column it lets SQLite read
-- store.OpenAdvisories from the index alone (a condition of a partial
-- index does not count as a column of it).
CREATE INDEX findings_open_group ON findings (ecosystem, source, asset_id, advisory, closed_at) WHERE closed_at IS NULL;

-- findings_open_host: what the actions of a host read (service-restart,
-- host-reboot, apt-sources), host by host. The condition must stay the
-- same text as in store.FindingQuery (hostLevelCond), or SQLite does not
-- use the index.
CREATE INDEX findings_open_host ON findings (asset_id, ecosystem, source, advisory)
    WHERE closed_at IS NULL AND (restart <> '[]' OR reboot = 1 OR state = 'fix_published');

-- The overview the action service computes with the actions: what the
-- summary, the watchlist and the unconfirmed list show of the findings
-- besides the actions. One row of JSON owned by the action service: data
-- in full, summary without the long lists (what level 0 reads).
CREATE TABLE overview (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    computed_at INTEGER NOT NULL,
    summary     TEXT NOT NULL,
    data        TEXT NOT NULL
) STRICT;

-- actions.hosts: the host IDs of the targets, in their order, so that the
-- action queue (level 1) lists actions without reading their targets'
-- details (finding IDs, packages).
ALTER TABLE actions ADD COLUMN hosts TEXT NOT NULL DEFAULT '[]';
UPDATE actions SET hosts = (SELECT json_group_array(t.value ->> '$.host_id') FROM json_each(actions.targets) t);
