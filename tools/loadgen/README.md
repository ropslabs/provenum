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
```

Every `-report` interval (default 1 minute) it prints the number of uploads, the HTTP status codes
and the upload latency (p50, p95, p99, max) for that interval. With `-server-pid` it also prints
VmRSS and VmHWM of the server process. At the end it prints the same for the whole run.
Results go into [docs/benchmarks.md](../../docs/benchmarks.md).
