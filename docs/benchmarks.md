# Benchmarks

Only measured numbers go here, each with the machine, version and command that produced it.
Reference numbers come from the test VMs (`tools/testvm/hetzner`), always with server type and
location (`terraform output placement`). Numbers from a development machine are marked as such
and are not a reference.

**Machines.** The M2 reference numbers are measured on Regular Performance VMs in `hel1`: server
`cpx32` (4 vCPU, 8 GB), targets `cpx22` (2 vCPU, 4 GB, x86). Hetzner had no Cost-Optimized (cx,
cax) capacity in December 2026. The M1 collector numbers (ROADMAP, M1 acceptance) were measured on
a `cx23` in `nbg1`. Same size, but a different CPU class and location, so the run times are not
directly comparable with the M2 numbers.

## Server: ingest and upload (`tools/loadgen`)

### Reference (test VM)

To be measured with the M2 acceptance: 1,000 simulated hosts for 1 hour on the server VM
(`cpx32`, `hel1`), RSS and upload latency.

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

## Server: SSH scans (`TestSSHScale`)

`PROVENUM_SSH_SCALE=30 go test -tags integration -run TestSSHScale ./test/integration`: 30 Debian 12
containers with sshd, installed mode, real scan service and ingest. Development machine: first
round 1.0 s (90 journal entries: baselines), second round 1.0 s (no entries).

## Collector (`provenum-collect`)

To be measured with the M2 acceptance on the Docker target (`cpx22`, `hel1`): peak RSS with 50 and
120 containers, measured from outside (`/usr/bin/time -v`, `scripts/bench-containers.sh`), and a
limit for future runs. Run times measured here are not directly comparable with the M1 run times
(`cx23`, `nbg1`); see "Machines" above.
