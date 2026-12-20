# ADR 0017: listening sockets and published ports as an exposure signal within alerts

- Status: accepted (2026-12-19; proposed and decided the same day, answers below)
- Date: 2026-12-19

## Context

An alert (ADR 0015: KEV, watchlist, EPSS ≥ 0.5 and in use) can cover many hosts and containers:
"upgrade openssl on 41 hosts". The operator acts on all of them, but has to start somewhere. The
targets where the vulnerable service accepts connections from other machines come first, those
where it only listens on loopback later.

Provenum knows which running process uses which package (`procmaps`) and which unit or container
the process belongs to. It does not know what those processes listen on. It also cannot see what
lies between a socket and an attacker: firewalls, NAT, cloud security groups and reverse proxies
are outside its view. A host that listens on all interfaces may be reachable from nowhere; one that
listens on loopback only may be published by a proxy on the same host.

Question of ADR 0015: does it help to act quickly on an important vulnerability? Yes: it orders
the targets of an alert by where an attack over the network is plausible first.

## Proposal

### 1. What the signal is

A fact Provenum observes on the host, never a claim about reachability:

| Value | Host process (listening socket) | Container (published port) |
|---|---|---|
| `all-interfaces` | bound to `0.0.0.0` or `::` | published on `0.0.0.0`, `::` or no host IP |
| `address` | bound to a specific address that is not loopback | published on a specific address that is not loopback |
| `loopback` | bound only to `127.0.0.0/8` or `::1` | published only on loopback |
| `none` | no listening socket | no published port (`EXPOSE` alone does not count) |
| `unknown` | collector failed, missing (older collector) or the socket's owner could not be read | runtime data missing or unreadable |

The value of a target is the widest of its sockets (`all-interfaces` > `address` > `loopback` >
`none`). IPv4-mapped IPv6 addresses count as their IPv4 address.

### 2. Where it comes from

- **Host:** a new collector `listeners` in `provenum-collect` (read-only, standard library only,
  ADR 0006). It reads `/proc/net/tcp`, `tcp6`, `udp` and `udp6` (the host's network namespace,
  where the collector runs): TCP sockets in state `LISTEN`, UDP sockets that are bound and not
  connected. Each socket's inode is attributed to processes through `/proc/<pid>/fd`
  (`socket:[inode]`), in the same pass over `/proc/<pid>` as `procmaps`, so the process carries
  its unit or container as `procmaps` attributes it. No new rights: the collector already runs as
  root to read `/proc/<pid>/maps` (ARCHITECTURE).
  - Not `ss -tlnpu` (as first suggested): the collector would depend on `iproute2` being installed
    and parse a text format meant for people; `/proc/net/*` is the data `ss` itself reads
    (`proc(5)`), stable and available on every Linux host.
- **Container:** the Engine API's container inspect, which `containers.docker` already calls:
  the actual port bindings (`NetworkSettings.Ports`, host IP and port per container port) and
  the network mode. A container with `NetworkMode` `host` takes the host's sockets of its
  processes instead. Ports only declared (`EXPOSE`, `Config.ExposedPorts`) are not published.
  The format is checked against the current Engine API documentation before implementing, and a
  real anonymised response is shown to the maintainer before it is committed.
- Sockets inside a container's own network namespace are not read: from outside the host, a
  container is reached through its published ports.

### 3. How it attaches to an alert

- An alert target is a host or container with the affected package. Its exposure is the widest
  value of the processes that **use** the affected package (`procmaps` "used by"). For a
  container, its published ports, when the package is in use in it or its use is unknown.
- A package not in use has no exposure value ("not running"), shown as such.
- Kernel findings get no value ("not applicable"): every listening socket reaches the kernel, and
  ranking by it would suggest a difference that does not exist.

### 4. What it changes in priority: only the order within one alert

- The targets of one alert are ordered: `all-interfaces`, `address`, `unknown`, `loopback`,
  `none`, not running. `unknown` comes before `loopback` (principle 8: unknown is not absent).
- It **never** changes an alert's class, its priority, its place in the queue or whether it is
  shown. A KEV alert stays P0 on a host that listens on loopback only. The EPSS class keeps "in
  use" as its criterion; exposure does not replace it.
- It is not used in the routine line or for findings outside the alerts.
- Level 1 (the queue) is unchanged. Level 2 (affected assets) shows the value per target and the
  order; level 3 (evidence) shows the sockets or bindings it came from (protocol, address, port,
  process or container).

### 5. Wording: always an approximation

- UI, CLI and API name what was seen: "listens on all interfaces (tcp 443, nginx.service)",
  "published on 127.0.0.1 only (8080/tcp)", "no listening socket", "unknown: collector
  `listeners` not run".
- Everywhere it is shown, one note says what it cannot know: "Approximation from listening sockets
  and published ports. Provenum cannot see firewalls, NAT, security groups or reverse proxies."
  The CLI column is headed "exposure (approx.)"; the API field `exposure` carries `basis` and the
  docs say the same.
- Provenum never says "internet-facing", "public" or "reachable from the internet". A test checks
  the user-facing strings of this feature for these words.

### 6. Not part of this

No port scans or connection attempts from the server, no parsing of firewall rules (nftables,
iptables), no guessing of reverse proxies, no use of an advisory's attack vector (Provenum has no
CVSS data, ADR 0010).

## Consequences

- The snapshot model gets a `listeners` section and container port bindings. Snapshots from older
  collectors have neither: their targets show `unknown` with the reason, never `none`.
- Coverage per host and collector (principle 8) includes `listeners`.
- Addresses and ports are inventory data like package lists: fixtures use documentation ranges
  (`192.0.2.0/24`, `2001:db8::/32`) or the test VMs' private `10.42.x` addresses.
- Reading `/proc/<pid>/fd` adds to the collector's runtime, which `aptsources` and the container
  chain already dominate (ROADMAP v0.1): measured on a host with 120 containers before it lands.
- Limits as for the other collectors (sockets per host, fd entries per process), so a host with
  very many sockets cannot make the snapshot unbounded.

## Decision (2026-12-19)

Accepted as proposed, with these answers and one addition:

1. **Placement:** after M3b, not a v0.1 condition.
2. **UDP:** included.
3. **Order:** `unknown` before `loopback`.
4. **One process → package attribution, shared:** the attribution of a process to the packages it
   uses must include libraries, read from `/proc/<pid>/maps` (`libssl3` loaded by nginx counts for
   nginx, not only nginx's own binary). It is built once and used by both this signal and the
   restart gap of M3b (PR 6, process start times and `/var/log/dpkg.log`). Today this attribution
   is `procmaps` (maps and exe → `dpkgfiles`, with unit or container from the cgroup); `listeners`
   and the restart gap extend that pass and its result instead of building a second one.
   *Built 2026-12-20 (M3b PR 6): the pass yields `collect.ProcMapsResult.Processes`, one
   `collect.Process` per process (PID, name, start time, unit or container, every mapped file
   with its package and whether it was deleted; `Packages()` and `Replaced()`). The snapshot's
   process groups are built from it, and `dpkglog` reads it as a dependency. `listeners` reads
   the same, adding each process's socket inodes from `/proc/<pid>/fd` in that pass.*
