# ADR 0005: `provenum collect` is strictly read-only

- Status: accepted
- Date: 2026-12-03

Since [ADR 0006](0006-separate-collector-binary.md), `provenum collect` is the separate binary
`provenum-collect`; this decision applies to it unchanged.

## Context

The M1 acceptance run showed that `aptsources` dominates the runtime of `provenum collect`
(1.4–1.9 s with 50 containers, 2.6 s with 120): it reads every apt list in full on each run.
A cache of the parsed lists would remove most of that work, but `collect` is a one-shot process,
so a cache that survives between runs has to live on the target host. That would make `collect`
write to the system it inventories. In the SSH temporary mode the binary is deleted after each
run and there is never a cache, so a cache cannot be the answer for every mode anyway.

## Decision

- `provenum collect` stays **strictly read-only**: it writes nothing to the host it inventories.
- Speed is gained first by profiling (pprof) and by parsing only the fields that are needed.
- A persistent cache is added only if that proves insufficient. In that case it is used only
  when its directory and file are owned by root and not writable by group or others, it is
  written atomically (temporary file + rename), and it is keyed by path, mtime, size and
  provenum version. A missing, foreign-owned or corrupt cache is ignored, never trusted.
- Work that repeats inside one run (e.g. several containers from the same image with an
  unchanged dpkg database) is deduplicated in memory, within that run only.

## Consequences

- Every collection mode behaves the same and leaves no trace on the target, which keeps the SSH
  temporary mode honest ("nothing remains afterwards" is an M2 acceptance criterion).
- Runtime improvements have to come from the parsers themselves; the measured numbers in
  `docs/benchmarks.md` show whether that is enough.
- If a cache is added later, this ADR is superseded by one that documents it as the only write
  `collect` performs.
