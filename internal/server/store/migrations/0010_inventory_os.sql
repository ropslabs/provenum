-- The OS of the host when dpkg last succeeded ("debian 12 bookworm"). The
-- matcher uses a package inventory only for that OS: after an in-place
-- release upgrade with a failed dpkg run, the kept inventory belongs to the
-- old release (ADR 0010). Empty: not recorded yet (hosts ingested before
-- this migration), set by the next successful dpkg run.
ALTER TABLE assets ADD COLUMN inventory_os TEXT NOT NULL DEFAULT '';
