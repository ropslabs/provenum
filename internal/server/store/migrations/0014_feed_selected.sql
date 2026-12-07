-- 0014: the release selection a feed's current generation was imported
-- with (feeds.sources.<name>.releases; [] = the releases the data itself
-- selects). When the configuration differs at server start, the kept
-- download is imported again, so that a change takes effect without
-- waiting for new data (ADR 0011).
ALTER TABLE feed_state ADD COLUMN selected TEXT NOT NULL DEFAULT '[]';
