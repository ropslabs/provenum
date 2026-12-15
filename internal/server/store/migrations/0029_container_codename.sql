-- 0029: container package matching (M4 step 2.5, ADR 0015).
--
-- The Debian release of a container is the VERSION_CODENAME of its own
-- os-release. Containers ingested before have '' until their next scan; the
-- matcher then takes the codename from the endoflife.date cycles.
ALTER TABLE workloads ADD COLUMN os_codename TEXT NOT NULL DEFAULT '';
