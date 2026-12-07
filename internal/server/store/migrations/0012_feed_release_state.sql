-- 0012: per-release state of feeds with distribution releases (ADR 0011).
-- A release that the source no longer has keeps its last good rows, frozen:
-- they are copied into every new generation, and missing_since says since
-- when. records is the release's row count in the current generation.
--
-- JSON object: {"<release>": {"records": N, "missing_since": "<RFC 3339>"}}
-- (missing_since only for frozen releases).
ALTER TABLE feed_state ADD COLUMN release_state TEXT NOT NULL DEFAULT '{}';

UPDATE feed_state SET release_state = COALESCE((
    SELECT json_group_object(release, json_object('records', n))
    FROM (SELECT release, count(*) AS n FROM feed_debian WHERE gen = feed_state.gen GROUP BY release)
), '{}') WHERE name = 'debian-tracker';
