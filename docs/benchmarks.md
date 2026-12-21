# Benchmarks

Only measured numbers go here, each with the machine, version and command that produced it.
Reference numbers come from the test VMs (`tools/testvm/hetzner`), always with server type and
location (`terraform output placement`). Numbers from a development machine are marked as such
and are not a reference.

**Machines.** The M2 reference numbers are measured on Regular Performance VMs in `hel1`: server
`cpx32` (4 vCPU, 8 GB), targets `cpx22` (2 vCPU, 4 GB, x86). Hetzner had no Cost-Optimized (cx,
cax) capacity in December 2026. The M1 collector numbers ([roadmap-archive.md](roadmap-archive.md), M1 acceptance) were measured on
a `cx23` in `nbg1`. Same size, but a different CPU class and location, so the run times are not
directly comparable with the M2 numbers.

## Server: ingest and upload (`tools/loadgen`)

### Reference (test VM)

Server VM `cpx32` in `hel1` (4 vCPU, 8 GB), Debian 12, package of commit 2ed86bb, TLS on the private
network, 2026-12-05. loadgen ran on the same VM:
`loadgen -server https://10.42.1.10:8443 -ca-file /etc/provenum/ca.pem -hosts 1000 -duration 1h -server-pid $(pidof provenum)`
(defaults: one snapshot per host every 15 minutes, seed 1: 5,056 containers, 989 host packages per
host on average). About 1.1 uploads per second.

| Phase | Uploads | Latency p50 / p95 / p99 (per minute) | Max |
|---|---|---|---|
| 0–15 min: first upload of every host (baselines) | 1,000 | 80–161 / 137–217 / 140–248 ms | 255 ms |
| 15–30 min: second upload (drift, collector failures) | 1,000 | 15–20 / 28–81 / 47–166 ms | 209 ms |
| 30–60 min: steady state | 2,000 | 15–19 / 25–38 / 28–85 ms | 110 ms |
| Whole hour | 4,000, all HTTP 200 | 20 / 175 / 207 ms | 255 ms |

Server RSS 33–41 MiB, peak (VmHWM) 42 MiB. No warnings or errors in the server log. Database after
the hour: 362 MB plus a 14 MB WAL, holding the latest raw snapshot per host, 1.69 million package
rows and 110,000 workloads for 1,003 hosts.

### Development machine (not a reference)

Laptop, Intel i7-1065G7 (4 cores), WSL2, Go 1.27.4, commit 70d7d86, SQLite on the WSL ext4 disk.
Server and loadgen ran on the same machine.

| Run | Command | Result |
|---|---|---|
| First upload of every host (all baselines) | `loadgen -hosts 1000 -once -concurrency 32` | 1,000 uploads in 3 min 57 s (≈4.2/s; one write transaction at a time), p50 6.3 s, p99 20.0 s (queued behind the single writer), server RSS peak 60 MiB |
| Second upload (mostly unchanged; 5 % drift, 2 % collector failures) | `loadgen -hosts 1000 -once -concurrency 8` | 1,000 uploads in 14 s (≈70/s), p50 73 ms, p95 168 ms, p99 279 ms, server RSS 40 MiB, peak 60 MiB |

Fleet: seed 1, 5,056 containers, 989 host packages per host on average. Database after both runs:
350 MB, mostly components (≈1.75 million package rows) and the latest raw snapshot per host. A
fleet of 1,000 hosts every 15 minutes needs about 1.1 uploads per second.

`BenchmarkIngest` (`go test -bench Ingest ./internal/server/ingest`), one host with 2,000
packages, 150 units and 20 containers with 300 packages each: unchanged snapshot 27 ms, first
ingest 127 ms, every package changed 300 ms.

## Server: matching, actions and summary with real Debian packages

### Development machine, first run (not a reference)

Laptop as above, 2026-12-09, server code of commit bea732b, all feeds imported live (Debian
tracker 152,414 rows). Server and loadgen ran on the same machine:

```sh
loadgen -hosts 1000 -once -concurrency 16 -measure 20 \
  -packages-old old-main,old-security -packages-new new-main,new-security   # 20260601 → 2026-12-09
```

The fleet had 989 packages per host on average. It still drew browsers at random (fixed since).

| What | Result |
|---|---|
| Uploads | 1,000 in 8 min 22 s, all HTTP 200; p50 6.5 s, p99 25.9 s (the matcher and the actions service wrote at the same time) |
| Matcher | about 1.7 s per host; 530 hosts matched after 18 minutes, when the run was stopped |
| Findings | 1.1 million open for 530 hosts (718,804 `affected`, 373,286 `fix_available`, 3,712 `fix_published`); chromium alone 241,187 |
| Server memory | RSS 2.5 GB, peak (VmHWM) 2.9 GB |
| Summary | `GET /api/v1/summary` did not answer within 40 s (HTTP 500 after the client gave up) |
| Database | 1.3 GB plus a 460 MB WAL |

Not usable at this scale: summary and actions read every open finding into memory on each
request and recompute, and every tracker import rematches every host. Planned changes:
[ROADMAP](ROADMAP.md), M3a.

### ADR 0013 step 1: shared assessments in the matcher (development machine, not a reference)

Laptop as above, 2026-12-10, all feeds imported live (Debian tracker 152,497 rows). Both
binaries ran on a copy of the same feed database, with the same loadgen fleet (200 hosts, 956
packages per host on average, packages 20260601 → 2026-12-10), one after the other. "First
match" is from the start of the uploads until the matcher is idle; the full rematch is the pass
over every host after a server restart (log line `match pass done`).

| What | Before (main) | Shared assessments |
|---|---|---|
| Full rematch, 200 hosts | 24.1 s (121 ms per host) | **6.2 s (31 ms per host)** |
| First match, 200 hosts | 98 s | 88 s |
| Server peak memory (VmHWM) | 720 MB | 770 MB |
| Findings | 292,699 | 292,699, identical in every field |

The full rematch is 3.9 times faster: tracker rows and the rows open at a version are computed
once per tracker generation, and each host only evaluates the advisories open at its versions.
The first match barely changes, since writing about 1,500 finding rows per host and the actions
recompute (which reads every open finding) dominate it; steps 2 and 4 address those. At this rate
a full rematch of 1,000 hosts takes about 30 s (target: under 5 minutes).

During the first attempt with 1,000 hosts on main, before this change, a pass over 120 hosts took
5 min 44 s (2.9 s per host) at 2.95 GB RSS, while uploads and the actions recompute competed for
the database; 7 of 1,000 uploads failed with a closed connection (EOF). The run was stopped.

### Uploads under overload (development machine, not a reference)

The EOFs above were uploads that waited for the single database writer past the server's 60 s
write timeout; Go then closes the connection without an answer, although the server had stored
all 1,000 snapshots. Since then an upload waits at most 15 s for one of 4 ingest slots and is
otherwise refused with `503` and `Retry-After: 10` ([server.md](server.md#configuration));
loadgen retries such a refusal up to 5 attempts, as `curl --retry 5` does on real hosts.

Same setup, 2026-12-10, 1,000 hosts with `-once` (every host at once, which a real fleet spread
over its upload interval does not do), while the matcher and the actions recompute ran:

| What | Before | 503 with Retry-After |
|---|---|---|
| Uploads without an answer (EOF) | 7 | **0** |
| Stored | 1,000 (7 of them reported as failed to the client) | 962 |
| Refused (`503`), retried | — | 766 |
| Refused on all 5 attempts (`http503`) | — | 38 |
| Longest request on the server | cut off at 60 s | 30.5 s |
| Duration | 4 min 57 s | 10 min 5 s |

Every upload now gets an answer, and the client knows whether its snapshot was stored. The 38
refused on all 5 attempts (about 50 s of retrying) are not lost data: the host sends again at
its next interval, and until then its coverage shows the previous snapshot's age. The ingest
rate (962 in 10 min, against 4.2 per second without a matcher running) is limited by the
matcher's finding writes and the actions recompute, which reads every open finding (up to 2.5 GB
RSS in this run); ADR 0013 steps 2 and 4 address both. A fleet of 1,000 hosts uploading every
15 minutes needs about 1.1 uploads per second.

### ADR 0013 step 2a: aggregation and scoped recompute (development machine, not a reference)

**Where the memory went.** A heap profile (pprof) of the 200-host run after step 1, at the peak
of the live heap:

| What | Live heap |
|---|---|
| Actions recompute reading every open finding into memory (292,699 rows) | 375 MB (94 %) |
| Shared assessments of the matcher (step 1) | 21 MB |
| Everything else | 3 MB |
| **Total** | **399 MB** (RSS about 2.2 times that: the garbage collector's headroom) |

Step 2a ([ADR 0013](adr/0013-shared-assessments.md), amendment) reads the findings group by group
(ecosystem, source package) from an index, keeps only counts and sets per group, recomputes only
the groups the matcher reports as changed (at most every 5 s), and stores the overview that
`GET /api/v1/summary` reads. A refused upload's `Retry-After` now places it behind the uploads
already waiting, at the rate the server admits uploads while others wait (measured); before,
it was mostly 10 s.

Same setup as above, 2026-12-10, 1,000 hosts with `-once`, the server with `GOMEMLIMIT=400MiB`
as in `provenum.service`. "All at once" starts every host at the same moment; "spread" starts
them evenly over 15 minutes (`-spread 15m`), as the upload timer in [hosts.md](hosts.md) does.
The API timings are 20 requests each after the matcher settled; the full rematch is the pass
over every host after a restart.

| What | Before (`main`, all at once) | 2a, all at once | 2a, spread over 15 min |
|---|---|---|---|
| Stored | 962 of 1,000 | **1,000** | **1,000** |
| Refused (`503`) and retried | 766 | 258 (each once) | **0** |
| Refused on all 5 attempts | 38 | **0** | **0** |
| Uploads without an answer (EOF) | 0 | 0 | 0 |
| Upload latency p50 / p95 | — | 15.3 s / 1 min 26 s | 112 ms / 4.4 s |
| Server peak memory (VmHWM) | up to 2.5 GB | **246 MB** | **232 MB** |
| `GET /api/v1/summary` p95 | — | 72 ms | 49 ms |
| `GET /api/v1/actions` p95 | — | 92 ms | 43 ms |
| Full rematch, 1,000 hosts | — | 37.5 s | 35.7 s |
| Peak memory after restart and rematch | — | 170 MB | 169 MB |
| Actions recomputes (full ones) | — | 79 (3) | 111 (3) |

All three ADR 0013 targets hold at 1,000 hosts: memory under 500 MB, summary and action queue
under 200 ms at p95, full rematch under 5 minutes. With the uploads spread, as on a real fleet,
no upload was refused. All at once, a quarter were refused once and stored on the retry.

### M3a acceptance: 1,000 hosts with real package lists (reference, test VM)

Server VM `cpx32` in `hel1` (4 vCPU, 8 GB), Debian 12, installed package of commit f36e3d6
(`provenum.service` with `GOMEMLIMIT=400MiB`), TLS on the private network, 2026-12-13. loadgen ran
on the same VM with real Debian 12 package lists (`scripts/loadgen-packages.sh 20260601`: installed
versions from snapshot.debian.org on 2026-06-01, offered versions of 2026-12-13), seed 1: 4,966
containers, 989 host packages per host on average. Feeds: Debian tracker of 2026-12-13 11:43 UTC
(153,107 rows), KEV 2026-12-11 (1,826), EPSS 2026-12-12. Each run started from the same copy of the
data directory (feeds only, no hosts), with `feeds.offline: true` so that no feed changed during
a run:

```sh
loadgen -server https://10.42.1.10:8443 -ca-file /etc/provenum/ca.pem -hosts 1000 -once [-spread 15m] \
  -packages-old old-main,old-security -packages-new new-main,new-security -measure 20 -server-pid "$(pidof provenum)"
```

| What | Spread over 15 min | All at once |
|---|---|---|
| Stored | **1,000** (log: 1,000 `snapshot uploaded`) | **1,000** (log: 1,000 `snapshot uploaded`) |
| Refused (`503`) and retried | **0** | 183 (all stored on a retry) |
| Uploads without an answer, refused on every attempt | 0, 0 | 0, 0 |
| Upload latency p50 / p95 / p99 | 60 ms / 93 ms / 220 ms | 5.1 s / 1 min 21 s / 2 min 43 s |
| Server peak memory (VmHWM), uploads and recompute | **232 MiB** | **231 MiB** |
| `GET /api/v1/summary` p95 (20 requests, after the matcher settled) | **39 ms** | **37 ms** |
| `GET /api/v1/actions` p95 | **31 ms** | **45 ms** |
| Full rematch after a restart (`match pass done`, `all=true`) | **18.9 s** | **19.0 s** |
| Peak memory after restart and rematch | 174 MiB | 176 MiB |

Both runs end at the same state: 209 open actions (4 P0, 3 P1, 202 P2) on 958 hosts. All three
ADR 0013 targets hold on the reference VM: memory under 500 MB (here at most 232 MiB = 243 MB), summary and action queue under
200 ms at p95, full rematch under 5 minutes.

### M4 step 2 acceptance: search at 1,000 hosts (reference, test VM)

Server VM `cpx32` in `hel1`, Debian 12, installed package (`provenum.service`, `GOMEMLIMIT=400MiB`),
TLS on the private network, 2026-12-16. On top of the 4 real test hosts, loadgen on the same VM
with real Debian 12 package lists (`scripts/loadgen-packages.sh 20260601`), seed 1: 1,000 hosts,
4,966 containers, 989 host packages per host on average. Feeds:
Debian tracker of 2026-12-16 15:17 UTC, KEV 2026.12.15, EPSS 2026-12-16.

```sh
loadgen -server https://10.42.1.10:8443 -ca-file /etc/provenum/ca.pem -hosts 1000 -once \
  -packages-old old-main,old-security -packages-new new-main,new-security -measure 20 -server-pid "$(pidof provenum)"
N=20 tools/testvm/hetzner/measure-where.sh   # on the server, after the matcher settled
```

Uploads, all at once (build of main with #100 and #101): 1,000 uploads in 9 min 13 s, 999 stored, 1 refused on every
attempt (`http503=1`), 387 retried; upload p50 / p95 / p99 15.4 s / 2 min 1 s / 3 min 22 s; server
peak memory 273 MiB; summary p95 76 ms, action queue p95 73 ms; full rematch after a restart
45 s (1,004 hosts). M3a, same command: all stored, 183 retried, p50 5.1 s, rematch 19 s (ROADMAP, ADR 0013
step 2b).

`GET /api/v1/where`, 20 requests per query, after the matcher settled (main with #100, #101 and #102):

| Query | p95 |
|---|---|
| `openssl` | **180 ms** |
| `libc6` | **333 ms** |
| `nginx` | **222 ms** |
| `openssl 3.0.15` | **175 ms** |
| `libc6 2.36-9+deb12u7` | **316 ms** |
| `openssl <3.0.16` | **171 ms** |
| `php >=8.2,<8.3` (660 matches) | **478 ms** |
| `nginx:1.27` | **117 ms** |
| `postgres:*` | **143 ms** |
| `registry.example.org/app/api:2.3` | **113 ms** |
| `CVE-2023-44487` | **218 ms** |
| `CVE-2026-111497` | **188 ms** |
| `CVE-2026-115819` | **224 ms** |

Before #102 every name search took about 8.5 s (p95 `openssl` 8,982 ms, `libc6` 8,954 ms, a name
without any match 8.6 s): the package query read every package row. Image searches took about
130 ms and CVE searches about 225 ms then, as after. Server peak memory during the searches 218 MiB. All queries are under the
500 ms target of the step 2 acceptance; the largest range search is the closest.

### Image actions (development machine, not a reference)

Laptop as above, Go 1.27.5, branch of ROADMAP M3b PR 7a, 2026-12-21:
`go test -run XXX -bench BenchmarkImageActions -benchmem -benchtime 5x ./internal/server/actions`.
Synthetic fleet at the internal target: 1,000 hosts with 5 running containers each, 300 open
advisories per container in 60 source packages, about a quarter fixed, from 50 images. `parts-MiB`
is what the action service keeps between recomputes for the containers; the time is one pass that
makes the image actions and container alerts from it (at most one recompute every 5 s).

| Version | Parts kept | One pass | Allocated per pass |
|---|---|---|---|
| First draft: every container's advisories as objects | 170 MiB | 830 ms | 146 MB |
| Fixed advisories as plain lists, the others only counted | 51 MiB | 446 ms | 109 MB |
| Plus one map access per container and advisory, three detail lines | **51 MiB** | **194 ms** | **50 MB** |
| M3b PR 7b: a second pass for variant `ubuntu-pro` (fixes only Ubuntu Pro has kept in a map of their own) | 51 MiB | 206–265 ms | |

PR 7b, `-benchtime 10x -count 3`: the synthetic fleet has no fix only Ubuntu Pro has, so this shows
what the second pass costs the others. Keeping those lists in `containerPart` itself had cost
64 MiB (two slice headers per container and source package); a container with such fixes keeps
them as plain lists, like the fixed ones.

To be measured on the reference VM with the M3b acceptance run (loadgen with real package lists).

## Ubuntu advisory import

`ubuntu-osv` (M3b PR 1, [feeds.md](feeds.md#ubuntu-osv)): Canonical's `osv-all.tar.xz` of
2026-12-18 (73 MB, 15.1 GB of JSON), default releases 20.04, 22.04, 24.04 and 26.04, 0 records
dropped.

### Development machine (not a reference)

WSL2 on a 6-core laptop, 2026-12-19, branch `ubuntu-osv-feed`. A throwaway test synced the feed
twice through the real code path (`Service.Sync`, a local TLS server serving the file, a fresh
SQLite database with `modernc.org/sqlite`); the second sync was a real import (state reset), so
the database held two generations during it. Peak size sampled every 2 s.

Option B (as built): kernel sources as one row per release, CVE and archive with all variants
(`feed_ubuntu_kernel`, a rowid table), every other source one row each (`feed_ubuntu`).
Option A (first version, replaced 2026-12-19): one row per source, so per kernel variant.

| | B: first import | B: second import | A: first import | A: second import |
|---|---|---|---|---|
| Rows | 208,641 (119,739 + 88,902 kernel rows) | same | 2,842,123 | same |
| Wall time | 1 min 51 s | 1 min 58 s | 6 min 50 s | 8 min 8 s |
| Database file after the import | 98 MB | 198 MB | 301 MB | 603 MB |
| Peak database + WAL during the import | 104 MB | 240 MB | 326 MB | 629 MB |
| CPU, both imports | 207 s user, 7 s system | | 270 s user, 74 s system | |
| Peak RSS, both imports | 248 MB | | 252 MB | |

The second import includes deleting the first generation; the file then stays at the size of two
generations, as SQLite keeps the freed pages for the next import. With B the import is bound by
decompressing and parsing (1 min 47 s alone, one core). With the kernel table as `WITHOUT ROWID`,
B took 189 MB per generation: its rows average about 1.4 KB, too large for that layout.

Where A's time went (same machine, measured separately): xz decompression alone 35 s;
decompression and parsing 1 min 47 s; inserting the 2.84 million rows alone 5 min 30 s. Inserting 1 million rows
took 73 s as built (primary key `(gen, release, source, advisory, pro)`, `WITHOUT ROWID`, index on
`advisory`); a 64 MB page cache (91 s), the key ordered by advisory (103 s), a rowid table with a
unique index (126 s), sorted input (118 s) and multi-row `INSERT` statements (50 rows: 95 s; 200
rows: 137 s) were not faster. For comparison: the same row count with the C SQLite library (Python,
synthetic rows of the same shape) took 30 s for all 2.85 million rows, 287 MB.

The reference measurement on the test VMs comes with the test before v0.1 (ROADMAP).

## Snapshot host: findings → actions

The M3a snapshot host (`tools/testvm/hetzner/ACCEPTANCE.md`, steps S, E, M): Debian 12, `cpx22` in
`hel1`, packages and apt sources pinned to snapshot.debian.org on **2026-06-01**, scanned in SSH
installed mode on 2026-12-13 by the server above (commit f36e3d6). Feeds: Debian tracker of
2026-12-13 11:43 UTC, KEV 2026-12-11, EPSS 2026-12-12.

**8,019 open findings → 1 action (P0 1: refresh package lists, "6228 fixes waiting"); watchlist:
1,782 advisories in 116 packages; 7 unconfirmed.**

- Open findings by state: 6,228 `fix_published`, 0 `fix_available`, 1,784 `affected` (no fix
  yet), 7 `unconfirmed` (6: Debian has not determined yet whether the package is affected;
  1: in KEV, Debian rates it unimportant).
- Why one action: the host's package lists are those of the snapshot (195 days old), so no fix is
  installable from its sources. Provenum does not suggest 39 upgrades apt cannot offer; it asks
  for fresh package lists first, P0 because known exploited vulnerabilities are among the fixes
  waiting.
- Recall against the advisories independent of Provenum (`expected-findings.sh` over Debian's DSA
  and DLA lists): 35 of 35 source packages, the kernel among them, and 5,513 of 5,513 CVEs have
  an open finding. The backport case (curl CVE-2023-46218: fixed upstream in 8.5.0, in Debian in
  7.88.1-10+deb12u5, installed 7.88.1-10+deb12u14) has no finding.
- Hand-checked sample: 25 findings (17 `fix_published` in 17 source packages including the kernel,
  5 without a fix, 3 unconfirmed) checked against the tracker's JSON with `dpkg --compare-versions`:
  25 correct, 0 false positives.

## Server: SSH scans (`TestSSHScale`)

`PROVENUM_SSH_SCALE=30 go test -tags integration -run TestSSHScale ./test/integration`: 30 Debian 12
containers with sshd, installed mode, real scan service and ingest. Development machine: first
round 1.0 s (90 journal entries: baselines), second round 1.0 s (no entries).

## Collector (`provenum-collect`)

### Reference (test VM)

Docker target `cpx22` in `hel1` (2 vCPU, 4 GB), Debian 12 (kernel 6.1), Docker 29.10.1, 2026-12-05.
`sudo PROVENUM_COLLECT_BIN=/usr/bin/provenum-collect scripts/bench-containers.sh N`: N containers,
half `debian:12-slim`, half `ubuntu:24.04`, plus two that were already running (nginx, postgres),
so the snapshot has N + 2 containers. Every collector `ok` (Podman `skipped`: not installed). The
script runs `provenum-collect --pretty`. Run times are not directly comparable with the M1 run
times (`cx23`, `nbg1`); see "Machines" above.

Before streaming: the `provenum-collect` package of commit 2ed86bb (`/usr/bin/provenum-collect`),
three runs each. External = `/usr/bin/time -v`, internal = `runtime.max_rss_kb`:

| Containers | Run time | Peak RSS, external | Peak RSS, internal | Difference |
|---|---|---|---|---|
| 50 | 0.50–0.51 s | 34.4–38.3 MiB | 33.8–35.8 MiB | +0.0 … +13.4 % |
| 120 | 0.89–0.96 s | 37.5–45.0 MiB | 32.2–37.6 MiB | +16.6 … +21.4 % |

More than 10 % above `max_rss_kb`: `encoding/json` builds the whole document in memory, and with
`--pretty` an indented second copy (120 containers: 2.2 MB compact, 3.7 MB pretty). Since commit
bf52cf6 `provenum-collect` streams the JSON: field by field and list element by list element, with
the same bytes as before.

The streaming numbers below come from a **test build of commit bf52cf6, not from a package**:
`go build -trimpath -ldflags '-s -w …'` (the flags of `make build`) from a clean checkout of that
commit, linux/amd64, copied to the VM. The old binary in the A/B rows is the 2ed86bb package.
Same VM, two runs each:

| Containers | Run time | Peak RSS, external | Peak RSS, internal | Difference |
|---|---|---|---|---|
| 50 | 0.53–0.56 s | 35.0–35.9 MiB | 33.6–35.9 MiB | +0.0 … +4.0 % |
| 120 | 0.82–0.93 s | 32.2–32.7 MiB | 32.2–32.7 MiB | +0.0 % |

Old binary (2ed86bb package) and new binary (bf52cf6 test build) alternating, 120 containers,
eight rounds, external peak RSS:

| Output | Before | After |
|---|---|---|
| `--pretty` (the benchmark script) | 33.8–41.2 MiB, +0.0 … +28.7 % | 32.0–38.8 MiB, +0.0 … +6.4 % |
| compact (SSH and upload modes) | 32.7–36.0 MiB, +0.0 … +6.7 % | 32.8–41.2 MiB, +0.0 … +6.5 % |

In compact mode, which SSH and upload use, the difference stays within the garbage collector's
variance of a few MiB, before and after. Streaming removes the extra copy in `--pretty` mode and
keeps the encoding from growing with the JSON.

**Limit for future runs: 64 MiB external peak RSS with up to 120 containers** on a `cpx22`. The
highest measured value is 45.0 MiB; the limit leaves room for that variance.
`scripts/bench-containers.sh` reports a run above it. The M1 run-time criterion (under 5 s with
50 containers) holds at 0.5 s.

### `aptsources` (test VMs)

Collector `aptsources`, `duration_ms` from the snapshot, three runs per VM, 2026-12-05, commit 2ed86bb.
`/var/lib/apt/lists` as after `apt update` with the image's default sources:

| VM | Lists | `aptsources` |
|---|---|---|
| server, `cpx32`, Debian 12 (loadgen running at the same time) | 174 MB, 21 `Packages` files | 109–146 ms |
| target, `cpx22`, Debian 12 | 175 MB, 22 `Packages` files | 155–181 ms |
| target, `cpx22`, Debian 13 | 262 MB, 24 `Packages` files | 137–174 ms |

The M2 speed-up without a cache (development machine: 610 → 125 ms for 150 MB) is enough; a cache
stays unnecessary.
