# ADR 0013: shared assessments per package version, precomputed summary

- Status: accepted (2026-12-10)
- Date: 2026-12-09
- Amends: ADR 0010 (where findings are stored; the states, rules and reasons stay)

## Context

M3a requires that summary and action queue answer in under 200 ms at loadgen scale. The first run
with real Debian 12 package lists (1,000 hosts, packages from 2026-06-01, `docs/benchmarks.md`)
showed that the current design does not scale:

- The summary did not answer within 40 s. The server peaked at 2.9 GB RSS.
- The matcher took about 1.7 s per host under load.
- Every host stores every finding: 792,116 rows for 530 hosts, without browsers, which loadgen
  no longer installs.
- Summary, watchlist and action computation read all open findings into memory, on each request
  and on each recompute.
- Every tracker import rematches every host.

Profiling on the same data (development machine, no concurrent load):

- **Matcher cost.** A host whose data did not change takes 143 ms, and a first match 512 ms.
  Under load it was 1.7 s: the matcher competed with uploads and with the action recompute for
  the single SQLite writer. Of the CPU time, about 21 % is the per-host query of the tracker rows
  for the host's sources, about 12 % evaluating them (`match.Debian`), and most of the rest is
  writing about 2,000 finding rows and their events.
- **Sharing.** Most of that work repeats for every host. The 792,116 host findings come from only
  10,782 distinct (release, source, installed version, advisory) evaluations and 1,510 distinct
  (release, source, version) pairs. What differs per host is per **source package**, not per
  advisory: 75,590 (host, source) pairs, about 143 per host.

How an advisory affects a package version is the same on every host. Only the apt candidate,
restart, use and privileged files depend on the host.

Findings are keyed by **asset**, not by host. Today an asset is a host. In M3b, containers
become assets of their own, and their packages are assessed the same way, so the data model must
not need a second rebuild for them.

## Decision

### 1. Assessments are shared, per (release, source, version)

- **`assessments`**: the matcher evaluates each (ecosystem, source, source version) once against
  the advisory data and stores the open advisories of that version, shared by all hosts that
  have it. Per row:
  - the advisory;
  - the tracker state: `affected` without a fix, or a fixed version above the installed one;
  - urgency, tracker status, no-DSA note;
  - an `unconfirmed` reason where the advisory data decides it (`undetermined`).

  An `assessed_versions` row per (ecosystem, source, version) records the feed generation it was
  computed from, also when no advisory applies. Unknown is not absent: a version that has no row
  has not been assessed. Assessments do not know which assets have the version: a host and a
  container image with the same Debian package version share one assessment.
- **`asset_sources`**: per asset and installed source package, only what depends on the asset:
  - the source version and its binaries;
  - the apt candidates and why a fix is not installable;
  - the restart and reboot state, use and privileged files;
  - asset-level unconfirmed reasons, such as a kernel not from a package.

  The key is the asset ID. Today it is the host ID; M3b adds container assets with IDs of their
  own, and their own asset-level data (for a container: the image and whether a newer image
  exists, instead of the apt candidate). Columns that apply to one kind only stay empty for the
  other; no column assumes a host.

  The running kernel is a source of the host asset (`linux` at the running build's version). Its
  assessment is shared like any other version.
- **An asset's findings are a join** of `asset_sources` and `assessments`. The state of each
  finding comes from that join, with the existing rules of ADR 0010:
  - `fix_available` if the candidate is at or above the fixed version;
  - otherwise `fix_published` with the host's reason;
  - `affected` without a fix;
  - unconfirmed from either side.

  The API keeps its shape. A finding is identified by (asset, ecosystem, source, advisory), and
  its ID in the API becomes that key. Action targets reference (asset, source) and list the
  advisories they close, instead of finding row IDs.
- **History stays complete, at the level where it happens.**
  - An asset event records a source version change of an asset. It lists the advisories that
    closed (`remediated`) or opened, in one row.
  - An assessment event records a change of the advisory data for a version, such as "fixed in
    3.0.17", "advisory removed" or "now undetermined", in one row for all hosts.
  - A finding's journal (`provenum actions show … --raw`, evidence events) merges both. The
    closing rules stay:
    - a failed dpkg closes nothing;
    - an advisory missing from the feed closes as `advisory_removed`, never `remediated`;
    - a frozen release (ADR 0011) keeps its assessments.

### 2. Incremental rematch

- Before a tracker import is committed, the feed service computes which (release, source) pairs
  changed between the two generations. Only the assessments of those sources are recomputed, and
  only for versions installed somewhere.
- Asset rows are untouched, since their candidates did not change. Assets whose findings change
  get their events through the assessment events.
- A full recompute runs when the releases or their frozen state change, on the first import, and
  on the daily run for the OS support dates. A scan or upload of a host recomputes that host's
  `asset_sources`, and assessments for versions not yet assessed.

### 3. Precomputed summary and aggregation in SQL

- The action service stores the overview with its time (`computed_at`) when it recomputes:
  counts, the KEV list, not installable, unconfirmed counts, and the security support sections.
  The counts include the open findings by state (`fix_available`, `fix_published`, `affected`,
  `unconfirmed`), so that "N open findings → M actions" can be read from the summary
  (ARCHITECTURE §6).
- `GET /api/v1/summary` reads the stored overview. Feed freshness and coverage gaps are cheap,
  so they are read live. The response shows the overview's time.
- The watchlist and "KEV without a fix" are aggregated in SQL over the join, grouped by
  (ecosystem, source), instead of loading findings into memory.
- Building the actions reads only asset sources with a fix (`fix_available` or `fix_published`)
  and their assessments.

### 4. Measurable targets

At 1,000 hosts with real package lists (`loadgen -packages-old/-new`, about 1,000 packages per
host, 30 % already current):

| Target | Limit |
|---|---|
| `GET /api/v1/summary` and `GET /api/v1/actions` | p95 < 200 ms |
| Server RSS | < 500 MB peak, during the first upload of all hosts and the following recompute |
| Full rematch of all hosts (`provenum` restart, or a tracker import that changes every release) | < 5 min |

Measured first on the development machine, then on the server VM in the M3a acceptance. Both
are recorded in `docs/benchmarks.md`.

Estimate from the profile:
- **Full rematch.** Today it is about 143 s in isolation (1,000 × 143 ms). With shared
  assessments, the tracker query and evaluation run about 1,500 times instead of 1,000 times per
  source, and the host part writes about 143 rows instead of about 2,000. The estimate is well
  under a minute.
- **RSS.** The data held at once is about 11,000 assessment rows and 143,000 asset-source rows,
  tens of MB. The 500 MB limit leaves room for the 1,000 parallel uploads.
- **Summary.** A stored overview reads in milliseconds.
- **Queue.** Its size depends on the number of targets per action (up to 1,000 hosts each). It
  is measured, not estimated. If it exceeds 200 ms, the list returns counts per action and the
  targets only in the action's detail (level 2), which is progressive disclosure anyway.
- **Worst case.** A fleet where every host has its own version of every package shares nothing.
  The matcher then costs what it costs today per host, without the competing full-table reads:
  about 2.5 minutes for a full rematch. loadgen has two versions per package. Real fleets have
  more, and that is accepted.

## Consequences

- **Storage.** About 11,000 assessment rows plus about 143,000 asset-source rows replace about
  1.5 million finding rows, with their 1.1 million events, at 1,000 hosts. The database shrinks
  accordingly.
- **Freshness.** The summary is as fresh as the last action recompute, normally seconds, and
  shows its time.
- **Migration.** A migration replaces `findings` and `finding_events`. The finding history of a
  development database is not carried over, because no release exists yet. Instead, the matcher
  rebuilds the current state on the first start. The migration and `docs/findings.md` say so.
- **Containers (M3b).** They add asset rows and their own asset-level data, not a new findings
  model.
- **Unchanged.** ADR 0010's states, rules and reasons, and the API's levels and shapes, except
  the finding IDs. Tests of the matcher rules run unchanged against the join.
- **Order of work.** Each step is measured before the next:
  1. shared assessments and asset sources, with the join;
  2. history;
  3. incremental rematch;
  4. precomputed summary and SQL aggregation.

## Amendment: order of work, and findings kept open after a fix (decided 2026-12-10)

Found while implementing step 1:

- **A gap in the join.** ADR 0010 keeps a finding open (`fix_available`, "restart needed") while
  the fix is installed but a process still maps the replaced files. The join of the installed
  version with its assessments does not yield such a finding: the installed version is fixed.
  **Proposal:** a replaced version stays in `asset_sources`, marked as only still loaded, as long
  as a process maps its files (procmaps). The join over that row yields the open advisories of
  the old version, with "restart needed"; the row goes when the processes are restarted or the
  next scan no longer shows them. The kernel needs nothing new: its row is the running build,
  and the installed images only decide between "reboot needed" and an upgrade.

  **Decided:** the row kept is the **oldest version whose files are still loaded**. A newer
  version installed in between does not replace it while the process keeps running: with
  u1 → u2 → u3 between two scans and a service running since u1, the row is u1, and the finding
  lists the advisories open at u1. When the version before an upgrade is unknown (the host's
  first scan already shows the new version, with processes mapping deleted files), no row is
  kept: a known gap, closed in M3b. Both cases have tests.

  *Implemented 2026-12-20, before the rest of step 2b (ROADMAP):* the rows are in
  `loaded_versions`, per binary package of the host, and ingest keeps them, the only place where
  the version before a snapshot, the new one and procmaps are known together (a match may follow
  several ingests). A row starts with a new version of a package whose replaced files a host
  process maps, and goes when no host process maps them, the package is removed or the kept
  version is installed again; while procmaps cannot tell, rows stay and an upgrade starts one. The
  matcher reads the rows next to the findings table; with `asset_sources` they become its rows
  marked as only still loaded.
- **The join and the history go together.** The findings table can only be dropped together with
  what replaces its history (opened, closed, events). The order becomes:
  1. **shared assessments in the matcher**: per tracker generation, the rows of a source and
     the rows open at a version are computed once (in memory); each host evaluates only the
     advisories open at its versions and those of its open findings. The findings table stays;
  2. **asset sources, the join and the history**, including the rows kept for a restart, the
     finding keys in the API, and the migration;
  3. incremental rematch;
  4. precomputed summary and SQL aggregation.

  Each step is still measured before the next.

- **Memory: the aggregation moves into step 2.** A heap profile of the 200-host run after step
  1 (`docs/benchmarks.md`): 94 % of the live heap (375 of 399 MB) is the action recompute
  reading every open finding (292,699 rows) into memory; the shared assessments take about
  21 MB. Extrapolated to 1,000 hosts that is about 1.9 GB live and 4 GB RSS. The join alone does
  not change this, since the actions would still read every finding. So step 2 also takes from
  step 4:
  - **Actions and overview never hold all findings.** They read them per group (ecosystem,
    source) and host, one at a time, and keep per group only what the action and the overview
    need (counts, host and advisory sets). The overview (summary, watchlist, unconfirmed) is
    stored with its time when the actions are recomputed; `GET /api/v1/summary` reads it
    (`overview_at` in the response) and never touches the findings.
  - **Recompute what changed, at most every 5 s.** The matcher reports per host the groups whose
    findings changed (all groups of the host when its match state changed: pending restarts
    and reboots, package sources, security support, OS support). The action service collects
    them and recomputes at most once per 5 s, only those groups on every host and the host's own
    actions, and closes only actions in that scope. Archiving or restoring a host, and a KEV or
    EPSS import, recompute everything. This relieves the single database writer, which the
    uploads share (503 under overload, `docs/server.md`).
  - **Upload spread.** The upload timer in `docs/hosts.md` uses `RandomizedDelaySec=` with
    `FixedRandomDelay=`, so each host has its own time within the interval; `loadgen -once
    -spread` simulates it. The acceptance measures both: spread (practically no 503) and all at
    once (503 with a successful retry allowed; no connection closed without an answer, no upload
    lost).
  - **`GOMEMLIMIT=400MiB`** in `provenum.service`, as a safety net below the 500 MB target.

  Step 2 is delivered in two parts, each measured: **2a** the aggregation, the scoped and
  rate-limited recompute, the stored overview, the upload spread and the memory limit, on the
  current findings table; **2b** asset sources, the join, the history, the finding keys and the
  rows kept for a restart.
