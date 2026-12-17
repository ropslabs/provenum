-- 0031: the running kernel of a host's latest match (store.KernelRun).
--
-- Kernel advisories are matched against the running kernel only; the where
-- search answers a kernel CVE from it, not from installed packages of the
-- kernel's source (linux-libc-dev, images that do not run). Hosts matched
-- before have '{}' until their next match, which the server runs at start.
ALTER TABLE match_state ADD COLUMN kernel TEXT NOT NULL DEFAULT '{}';
