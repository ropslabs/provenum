-- 0013: support status of each host's OS release from endoflife.date
-- (ARCHITECTURE §5.3, ADR 0009). JSON object: status (supported, ending,
-- ended, extended, unknown), product, cycle, ends (YYYY-MM-DD) and reason.
-- ended is what os-migration is built from.
ALTER TABLE match_state ADD COLUMN os_support TEXT NOT NULL DEFAULT '{}';
