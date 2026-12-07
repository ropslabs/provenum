-- 0011: endoflife.date (MIT), every release cycle of every product
-- (ADR 0009, ARCHITECTURE §5.3). Dates are YYYY-MM-DD, '' when unknown or
-- not applicable. For Debian, eoas_from is the end of the regular security
-- support, eol_from the end of LTS and eoes_from the end of ELTS; for
-- Ubuntu, eol_from is the end of standard security maintenance and
-- eoes_from the end of ESM.
CREATE TABLE feed_eol (
    gen          INTEGER NOT NULL,
    product      TEXT NOT NULL,    -- endoflife.date product, e.g. debian
    release      TEXT NOT NULL,    -- release cycle, e.g. 12
    codename     TEXT NOT NULL,    -- e.g. Bookworm, '' if none
    release_date TEXT NOT NULL,
    lts          INTEGER NOT NULL,
    eoas_from    TEXT NOT NULL,    -- end of active support
    eol_from     TEXT NOT NULL,    -- end of life
    eol          INTEGER NOT NULL, -- isEol when the data was generated
    eoes_from    TEXT NOT NULL,    -- end of extended support
    maintained   INTEGER NOT NULL, -- isMaintained when the data was generated
    latest       TEXT NOT NULL,    -- latest version of the cycle, '' if unknown
    UNIQUE (gen, product, release)
) STRICT;
