-- 0019: CISA's own texts of a KEV entry (decided 2026-12-08): the summary
-- shows known exploited vulnerabilities without a fix with what CISA says to
-- do about them (requiredAction, notes) and what they are (shortDescription).
ALTER TABLE feed_kev ADD COLUMN short_description TEXT NOT NULL DEFAULT '';
ALTER TABLE feed_kev ADD COLUMN required_action TEXT NOT NULL DEFAULT '';
ALTER TABLE feed_kev ADD COLUMN notes TEXT NOT NULL DEFAULT '';

-- The current generation has no texts. Forget what the last download was,
-- so that the next sync imports the catalog again even when it is
-- unchanged; until then the entries stay current, without texts.
UPDATE feed_state SET etag = '', source_modified = 0, sha256 = '' WHERE name = 'kev';
