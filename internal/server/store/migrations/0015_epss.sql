-- 0015: FIRST EPSS scores (ADR 0009, ADR 0010), one row per CVE.
-- Generations work as in 0007: only feed_state.gen of 'epss' is current.
CREATE TABLE feed_epss (
    gen        INTEGER NOT NULL,
    cve        TEXT NOT NULL,
    epss       REAL NOT NULL,   -- probability of exploitation activity in the next 30 days, 0 to 1
    percentile REAL NOT NULL,   -- share of scored CVEs with the same or a lower score, 0 to 1
    UNIQUE (gen, cve)
) STRICT;

-- What the source says its data is: for EPSS the model version and the
-- date of the scores (the CSV's comment line). '' when it says nothing.
ALTER TABLE feed_state ADD COLUMN data_version TEXT NOT NULL DEFAULT '';
ALTER TABLE feed_state ADD COLUMN data_date TEXT NOT NULL DEFAULT '';
