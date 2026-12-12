-- 0023: an action's effect, the short line under its title at level 1
-- ("closes 3 CVEs, 1 known exploited", "23 fixes waiting"); the title
-- says only what and where ("Upgrade openssl · 3 hosts").
ALTER TABLE actions ADD COLUMN effect TEXT NOT NULL DEFAULT '';
