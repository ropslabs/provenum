-- 0016: what keeps a fixed finding open (ADR 0010).
--
-- restart: the fix is installed, but these still run the old code
-- (procmaps: a process maps deleted files of the source's packages); a
-- service-restart fixes it. reboot: the fixed kernel is installed, not
-- running; a host-reboot fixes it. The matcher sets both when it
-- recomputes, which it does at server start.
ALTER TABLE findings ADD COLUMN restart TEXT NOT NULL DEFAULT '[]';
ALTER TABLE findings ADD COLUMN reboot INTEGER NOT NULL DEFAULT 0 CHECK (reboot IN (0, 1));

