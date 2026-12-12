-- 0024: what a package-upgrade leaves open, counted per cause ("10 CVEs:
-- no fix in Debian yet"). It explains "closes 24 of 34 CVEs" and is level
-- 2 next to the reasons, which say only what decides the priority.
ALTER TABLE actions ADD COLUMN not_closed TEXT NOT NULL DEFAULT '[]';
