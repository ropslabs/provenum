# ADR 0007: Ingest: inventory, journal and coverage from snapshots

- Status: accepted
- Date: 2026-12-04
- Amended: 2026-12-04, before release: snapshots ordered by receipt time, duplicates, archived
  hosts (see "Amendment" below; the text above it is updated to match)
- Amended: 2026-12-21, before release: the order comes from a sequence, not the server's clock
  (see "Amendment (2026-12-21)")

## Context

Every collection mode delivers the same snapshot (§4.4). The server keeps the latest raw
snapshot of each host for the life of the host. Ingest turns snapshots into the inventory that
matching (M3) works on: assets, workloads and components. It also records what changed (the
journal) and what is known and how well (coverage).

Two principles shape it. **Unknown is not absent**: a section whose collector did not succeed
must never delete data or journal removals. **Correct before complete**: the journal must be
usable as evidence ("when was openssl patched on web-01?"), so it records only changes that were
actually observed.

Scale target: 1,000 hosts and 5,000 containers on one small server, scanned every 15 minutes
(about 1.1 snapshots per second). Most snapshots are unchanged.

## Decision

**Asset = host record.** Each host has at most one asset row, keyed by the host ID and removed
when the host is purged. It holds the identity the host reports (hostname, machine ID, boot ID,
arch), the OS release, the kernel facts, `last_seen` (when the server received the latest
ingested snapshot), that snapshot's `collected_at` by the host's clock and the difference of the
two (`clock_skew`). A machine ID shared with another asset is shown as an identity warning. Assets are
never merged.

**Sections and their collectors.** Ingest handles each section only if its collector reported
`ok`:

| Section | Collector | Stored as |
|---|---|---|
| host identity | `host` | asset columns |
| OS release | `osrelease` | asset columns |
| kernel | `kernel` | asset columns |
| packages | `dpkg` | components of the host (no workload) |
| units | `systemd` | workloads `unit` |
| containers of one runtime | `containers.docker`, `containers.podman` | workloads `container` (key: runtime + container ID) |
| container packages | `containerpkgs` **and** the container's own `inventory.status` = `ok` | components of that container |

`aptsources`, `procmaps`, `privileged` and `dpkgfiles` feed matching and priority in M3. Until then they are
used from the raw snapshot, which is kept, and they still get coverage rows.

A section whose collector failed, was skipped or unsupported keeps its previous rows unchanged.
This includes containers when Docker is stopped (`failed`) or no longer installed (`skipped`).
Nothing is deleted and nothing is journaled. The same holds per container: a container whose
inventory failed or was skipped (for example, a stopped container) keeps its previous packages.

**Diff in one write transaction per snapshot.** Ingest loads the asset's current rows, compares
them with the snapshot and writes only the differences (inserts, version updates, deletes) with
their journal entries. A per-section hash of the normalised section is stored with the coverage
row. An unchanged section is not diffed again, and only `last_success` moves.

**Order by receipt.** Snapshots are ordered by when the server received them (end of the SSH
collection, or the upload request). Neither clock decides the order: the server numbers
snapshots as they reach ingest, in memory. A snapshot of a host whose number is lower than the
last one written is refused; that happens only when two ingests of one host race. All times
ingest writes (`last_seen`, coverage `last_run` and `last_success`, journal `observed_at`) are
receipt times, so a host whose clock jumped back keeps being collected and does not go stale.
`collected_at` is kept for plausibility: beyond `clock_skew_tolerance` (5 minutes) the skew is
returned as a warning, logged and shown in the host's coverage summary. The sha256 of the raw
snapshot last ingested is stored with the asset; the same snapshot again (a retried upload) is a
duplicate: nothing is written, and the host does not count as seen again.

**Journal.** Entries are `added`, `removed` or `changed` (old → new version) for packages,
units and containers, with `observed_at` = the snapshot's `collected_at`. To keep the journal
honest and small:

- The **first** successful run of a section records one `baseline` entry ("1,532 packages
  observed"), not one `added` entry per item. Nothing was observed being added.
- A **new container** is journaled once (`added`, with image). Its packages form its baseline.
  A **removed container** is journaled once. Package changes inside a container are journaled
  only while it keeps its ID (rare; `apt-get` inside a running container). A recreated container
  (new ID, as compose does) shows as removed plus added. Its image is the part that changed.
- Unit state changes (active → failed) are current state, not journal entries.

Journal entries are kept 400 days (`journal_retention`).

**Removing a host archives it.** `hosts remove` sets `archived_at`: the host is not collected,
its ingest tokens are revoked, an import leaves it alone, and it leaves the host list. Inventory,
journal and the last snapshot stay, and the journal stays queryable, because it is evidence.
`hosts restore` makes it active again. Only `hosts purge` deletes an archived host with all its
rows (journal included). It is a separate, confirmed command, and the audit log records it with the
counts of what was deleted. Exporting evidence before a purge is a later feature.

**Coverage.** One row per asset and collector holds: the last status and error, `last_run`,
`last_success`, the consecutive failed runs, and the section hash. `unsupported` and `skipped`
are definite answers, not failures. How current a workload is follows from the coverage of its
collector (`systemd`, `containers.<runtime>`), so workloads carry no per-scan timestamp that
would cost a write per container and scan. A collector is shown
as `stale` after `stale_after_runs` (default 3) consecutive runs without success. An asset is
stale when it has not been seen for `asset_stale_after` (default 24 h). Both are computed when
read, never stored. A scan that fails before any snapshot (host unreachable, authentication,
timeout) records a failed run for every collector the asset has a coverage row for. The error
says the host could not be collected, and no data changes.

**Where ingest runs.** It runs right after a successful SSH scan, in the scan worker. It runs in
the upload handler too, before the response, so the uploader learns about rejected snapshots.
Ingest errors are logged and returned to the caller. The raw snapshot is still stored, so a fixed
server can re-ingest it.

## Consequences

- Matching (M3) reads components and workloads from tables, not from snapshots. Data that M2
  does not ingest (apt lists, in-use files) comes from the kept raw snapshot until M3 adds tables.
- The journal starts with a baseline per host and section. "Installed since" before the first
  scan is unknown, and that is shown as such.
- A container that is often recreated produces two journal entries per recreate, not one per
  package.
- Containers of an uninstalled runtime stay as stale rows until the host is purged or a later
  cleanup command or rule removes them (ROADMAP, Later). They are never silently dropped.
- Ordering by receipt accepts a snapshot whose `collected_at` lies far in the past (a host clock
  that jumped back, or an old snapshot replayed with the host's own token) and reports the skew.
  Refusing it would let a wrong clock silently turn a host stale. The ingest token is bound to
  the host, so a replay could not change any other host.
- The journal is not lost by removing a host by mistake; purging is explicit and audited.

## Amendment (2026-12-04)

Decided after review, before any release, so there is no migration of meaning for users:

- Ordering by the server's receipt time instead of `collected_at`, with `clock_skew` as a
  plausibility check and duplicate detection by hash (above). The first version refused
  snapshots with an older `collected_at`. A host whose clock jumped back would then have failed
  every run until its clock caught up, and gone stale without a real cause.
- `hosts remove` archives; `hosts purge` deletes (above). The first version deleted the host's
  journal with it.
- Containers of a `skipped` runtime: unchanged for M2, cleanup planned (ROADMAP, Later).

## Amendment (2026-12-21)

The order of a host's snapshots no longer compares receipt times. The server's wall clock can
step back (NTP, a resumed VM; about 3 s every 32 s on WSL). Every scan of a host was then
refused as "received before the last one ingested" until the clock caught up, for as long as the
step, and the host went stale. The flaky `TestScanJournalAndInventory` showed this.

- The ingester numbers each snapshot when it reaches ingest and serialises the ingests of a host.
  A snapshot whose number is lower than the last one written for the host is refused.
  The numbers live in memory: no ingest outlives the process, so a restart needs none.
- The receipt time is still recorded as `last_seen`, coverage and journal time, and is used for
  display and staleness. After a step back it can be earlier than the time before it, so journal
  entries of that host can be listed slightly out of order for the size of the step.
- Races are possible only between two uploads of one host. SSH scans of a host never overlap, and
  an SSH host does not accept uploads.
