# loadgen

Simulates many hosts that upload snapshots to a Provenum server (upload provider), for scale
tests (ROADMAP M2: 1,000 hosts for an hour).

It creates the hosts (`<prefix>00000`, …, mode `upload`, label `loadgen`) and an ingest token for
each. Then every host sends one snapshot per `-interval`. The hosts have fixed offsets, so the
load is spread evenly. The fleet is generated from `-seed` and looks like real hosts:

- 600–1,400 packages per host and 60–150 units;
- containers per host Poisson-distributed around `-containers` (default 5), from eight image
  profiles that share package sets (one is Alpine, without dpkg: `unsupported`);
- drift: with chance `-drift` per run a host upgrades 1–20 packages, and with chance `-recreate`
  a container is recreated with a new ID;
- with chance `-fail-rate` per run a collector fails, and its section is omitted, as
  `provenum-collect` does.

```sh
go build -o bin/loadgen ./tools/loadgen
export PROVENUM_TOKEN=pvn_usr_...                 # admin scope: creates hosts and tokens
bin/loadgen -server https://provenum.example.org -ca-file ca.pem -hosts 1000 -duration 1h \
  -server-pid "$(pidof provenum)"                 # on the server machine: also report its RSS
bin/loadgen -hosts 1000 -once -cleanup            # one snapshot per host, as fast as possible, then remove them
bin/loadgen -hosts 1000 -once -spread 15m         # one snapshot per host, started evenly over 15 minutes
```

`-once` alone sends every host's snapshot at once (at most `-concurrency` in flight): the worst
case, as when every host of a fleet is set up at the same moment. Real hosts with a timer and
`RandomizedDelaySec=` ([docs/hosts.md](../../docs/hosts.md#upload-hosts)) arrive spread out;
`-once -spread 15m` simulates that for the first upload of every host. The M3a acceptance measures
both ([ACCEPTANCE.md](../testvm/hetzner/ACCEPTANCE.md)).

**Real Debian packages.** By default package names and versions are made up, so the matcher
finds nothing. With `-packages-old` and `-packages-new` the hosts get real Debian 12 packages:

- each host has the old versions installed (from snapshot.debian.org at a fixed date), and apt
  offers the current ones;
- every host has the `required`, `important` and `standard` packages, and the rest comes at
  random from server sections (libraries, daemons, tools; no games, desktops, browsers or office
  suites);
- `-patched` (default 0.3) is the share of packages already at the current version;
- drift upgrades packages to the current version;
- the snapshots carry apt lists and sources like `provenum-collect`'s, so fixes are checked
  against what apt offers.

`scripts/loadgen-packages.sh [YYYYMMDD]` downloads the four indices into `bin/loadgen-data`
(public archive metadata, about 100 MB unpacked; needs curl and xz):

```sh
scripts/loadgen-packages.sh 20260601
bin/loadgen -hosts 1000 -once \
  -packages-old bin/loadgen-data/old-main,bin/loadgen-data/old-security \
  -packages-new bin/loadgen-data/new-main,bin/loadgen-data/new-security \
  -measure 20 -server-pid "$(pgrep -x provenum)"
```

**Measuring the API.** `-measure N` waits, after the uploads, until the summary sentence has not
changed for `-settle` (default 20 s), so that matcher and actions are done. Then it requests
`/api/v1/summary` and `/api/v1/actions` N times each and prints p50, p95 and max. The token needs
the `read` scope as well (the init admin token has it).

Every `-report` interval (default 1 minute) it prints the number of uploads, the HTTP status codes
and the upload latency (p50, p95, p99, max) for that interval. A `503` (server busy) is retried
after its `Retry-After` plus up to a second of jitter, at most 5 attempts per snapshot, as
`curl --retry` does on real hosts. `busy-retried=N` counts these retries; the status codes and the
latency (from the first attempt to the final answer) count each snapshot once, so a snapshot still
refused on its fifth attempt shows as `http503`. `errors=N` counts uploads without an answer, such
as a connection closed by the server (EOF): the server must answer every upload, so any error is a
finding. Errors are not retried. With `-server-pid` it also prints
VmRSS and VmHWM of the server process. At the end it prints the same for the whole run.
Results go into [docs/benchmarks.md](../../docs/benchmarks.md).
