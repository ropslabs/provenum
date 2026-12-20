# `provenum-collect`

`provenum-collect` inventories the local host and prints one JSON snapshot to stdout. It is a
separate, small binary (package `provenum-collect`) and the single collector entry point for
every collection mode: the server runs it over SSH, automation uploads its output, and the agent
(later) uses the same collectors. It only reads; it never changes the system, never runs
`apt-get update`, and never executes package manager commands. It contains no server code, no
database, no SSH or crypto libraries ([ADR 0006](adr/0006-separate-collector-binary.md)).

```sh
sudo provenum-collect --pretty > snapshot.json
```

It takes no arguments, only flags; in SSH installed mode it runs as a forced command with exactly
the defaults (see [ARCHITECTURE §4.1](ARCHITECTURE.md#41-collection-modes)).

Run it as **root** for a complete inventory. Without root it still runs, warns on stderr, and the
collectors that need root (`containerpkgs`, `procmaps`) report `failed` with the reason.

## Flags

| Flag | Default | Purpose |
|---|---|---|
| `--pretty` | off | Indent the JSON |
| `--version` | — | Print version, commit and build date (`--json` for JSON) and exit |
| `--root` | `/` | Filesystem root to inventory |
| `--proc` | `/proc` | procfs of the host |
| `--docker-socket` | `/run/docker.sock` | Docker Engine API socket |
| `--podman-socket` | `/run/podman/podman.sock` | Podman API socket (Docker-compatible) |
| `--timeout` | `60s` | Hard time limit per collector |
| `--container-budget-mib` | `128` | dpkg data read from all container roots together (see below) |

## Limits for untrusted input

Container filesystems are **not trusted**: anyone who can start a container controls its
`/var/lib/dpkg`. The collector reads them streaming and within fixed bounds. Exceeding a bound is
an error for that container (`inventory.status: failed` with the reason), never a silently
truncated package list, which would look complete.

| Bound | Host | Each container |
|---|---|---|
| dpkg status file (or all of `status.d/`) | 32 MiB | 8 MiB |
| one `.list` file | 16 MiB | 16 MiB |
| all `.list` files | 128 MiB | 32 MiB |

All containers of one run share **one budget** (`--container-budget-mib`, default 128 MiB) for the
dpkg data they read, across all 8 parallel workers. It keeps several crafted containers, each
within its own bounds, from adding up to an out-of-memory condition. The file index keeps about
1.8 bytes of heap per byte read, so the default bounds the heap used for container inventories to
roughly 230 MB. A read that fails gives its share back. When the budget runs out, the affected
containers report `failed` (or, if only the file index did not fit, their packages without a file
index: `package_index: unavailable` in `processes[]`), and a warning names the flag to raise it.

Which containers are left out is **the same on every run**, not a matter of which worker came
first, so coverage does not flip between runs. The collector first measures each container's dpkg
data from file sizes alone (no reading), then admits containers **in order of name, then ID**:
first fit against the budget, with the file index if it fits, else packages only. Only then are
the admitted containers read in parallel; the budget is still charged while reading, as a hard
bound in case files grow in between. Containers of the same image with an unchanged dpkg database
share one read and one decision. A container over its own bounds is refused from its sizes,
without reading it.

Measured real data: container images (Debian 11–13, Ubuntu 22.04–26.04, `golang`) have status
files of 70–200 KB and `.list` files of 0.2–0.8 MB in total; containers of the same image with an
unchanged dpkg database are read once. A typical host has under 1 MB and a few MB, a full desktop
about 5 MB and 20 MB.

## Collectors

Every collector reports `ok`, `failed`, `unsupported` or `skipped` in `collectors[]`, with an
error and warnings. **A section whose collector did not succeed is omitted, never sent empty**;
an empty list means the collector succeeded and found nothing. Consumers must check the status
before trusting a section ("unknown is not absent").

| Collector | Reads | Snapshot section | Needs root |
|---|---|---|---|
| `host` | `/proc/sys/kernel/{hostname,random/boot_id}`, `/etc/machine-id`, `uname` | `host` identity | no |
| `osrelease` | `/etc/os-release`, `/usr/lib/os-release` | `host.os` | no |
| `dpkg` | `/var/lib/dpkg/status` (or distroless `status.d/`) | `packages[]` | no |
| `dpkgfiles` | `/var/lib/dpkg/info/*.list` | — (path → package index used by others) | no |
| `aptsources` | `/var/lib/apt/lists/*`, `/etc/apt/sources.list`, `/etc/apt/sources.list.d/*.{list,sources}` | `apt_lists[]`, `available[]`, `apt_sources[]` | no |
| `kernel` | `/proc/sys/kernel/{osrelease,version}`, owners of `/boot/vmlinuz-*`, `/run/reboot-required`, `/sys/kernel/livepatch` | `host.kernel` | no |
| `systemd` | systemd over the system D-Bus | `units[]` | no |
| `containers.docker` / `containers.podman` | Engine API on the unix socket | `containers[]` | socket access |
| `containerpkgs` | `/proc/<pid>/root/…` of running containers | `containers[].inventory` | yes |
| `procmaps` | `/proc/<pid>/{exe,maps,cgroup,comm,stat}`, `/proc/stat` | `processes[]` | yes |
| `dpkglog` | `/var/log/dpkg.log`, `dpkg.log.1`, `dpkg.log.N.gz`, `/etc/localtime` | `package_log` | no |
| `privileged` | `lstat` and the `security.capability` attribute of the files in `/var/lib/dpkg/info/*.list` | `privileged_files[]` | no |

Notes:

- `apt_sources[]` lists the source entries apt is configured with, in both formats (one-line
  `.list` and deb822 `.sources`; entries with `Enabled: no` left out): file, types (`deb`,
  `deb-src`), suites and components. **URIs and options are never reported**: they can carry
  credentials or tokens. A file that cannot be read or parsed is listed with `error`; its entries
  are then unknown. The server uses them to tell "apt update has not run" from "the security
  repository is not configured" ([ADR 0010](adr/0010-finding-states-priority-kernel.md)).
- `privileged_files[]` lists the host's package files that start with raised privileges: the
  setuid or setgid bit (`sudo`, `pkexec`, `passwd`) or file capabilities (`ping` with
  `cap_net_raw`), with their owning package, octal mode (`4755`) and capabilities by name
  (`permitted`, `inheritable`, `effective`, as `getcap` shows them). Their flaws are exploited by
  starting them, so they count whether or not they run at scan time. Only files registered by
  dpkg are checked, with `lstat` and `lgetxattr` (symlinks are never followed); data trees are
  skipped (`/usr/share`, `/usr/include`, `/usr/src`, `/etc`, `/var`, `/boot`, kernel modules and
  firmware). A file whose mode cannot be checked fails the collector rather than being left out. A
  file whose capabilities cannot be read is listed with `capabilities_unknown` (the reason), since
  it may have any. Container images are not checked.
- `processes[]` leaves out the scan's own processes: `provenum-collect` itself and its
  ancestors that started at most 10 minutes before it, never PID 1. Over SSH these are `sudo`, the
  shell and the session's `sshd-session` (on Debian 12 a per-connection `sshd`); they end with the
  scan, and listing them would name them as users of their libraries and as restarts on every
  host. The SSH listener, cron or an agent that started the collector run longer and stay. The
  start time decides, not the parent: where `sshd` runs as PID 1 (a container), the session's
  `sshd-session` is a child of PID 1 like a daemon on a systemd host. A daemon started less than
  10 minutes before the scan that itself started the collector misses its own use in that scan.
- `processes[].restart_needed[].start` is when the process started, by the host's clock
  (`starttime` of `/proc/<pid>/stat` plus `btime` of `/proc/stat`); absent when unknown.
- `package_log` is the upgrade history of only the host packages whose replaced files a running
  host process maps (from `procmaps`; processes in containers do not count): each upgrade with
  the package (`name:arch`), the versions `from` and `to`, and `time`, when the new files were
  unpacked (its `status unpacked` entry; files are replaced after the `upgrade` entry). dpkg
  writes local time; it is converted with `/etc/localtime` (UTC without it, as glibc does; a file
  that does not parse fails the collector). Rotated logs are read newest first, plain or gzip,
  up to the first that is missing or cannot be read (a warning names it); `since` is the oldest
  entry read: the history is complete from then on. With no package to look up, the logs are not
  read and `upgrades` is empty; without a log, `since` is absent. At most 5,000 upgrades, the
  newest (then `since` moves to the oldest kept). The server tells from it which version a
  process started before an upgrade still runs ([ADR 0010](adr/0010-finding-states-priority-kernel.md)).
- `machine_id` is **not unique** across cloned VMs; never use it as the only identity.
- `available[]` lists the versions present in apt's lists. It does not evaluate pinning or
  `NotAutomatic` archives (e.g. backports); `apt_lists[]` carries that metadata. A version's
  `phased` is the lowest `Phased-Update-Percentage` (0 to 99) its lists give: Ubuntu's phased
  update, which `apt upgrade` holds back on a machine not yet in the phase (apt_preferences(5): apt
  decides from the source package, the version and `/etc/machine-id`, which is not collected).
  Absent when no list gives one below 100; a value that is not an integer from 0 to 100 is ignored.
- apt lists are read uncompressed, gzip- or **lz4**-compressed (lz4 is how Docker's Debian images
  keep them, via `Acquire::GzipIndexes`). The lz4 decoder is Provenum's own
  (`internal/collect/lz4`, standard library only, verified against the reference implementation
  by a fuzz test); like every list, the decompressed size is capped, and a frame that is damaged
  or uses a feature apt never writes (dictionaries, the legacy format) is an error, not a guess.
  Lists stored with xz, zstd, bzip2 or lzma are **reported as unreadable**: the list keeps its
  `apt_lists[]` entry with an `error`, a warning names it, and its versions are missing from
  `available[]`. A missing version there therefore never means "no fix
  available" unless every relevant list was read.
- `kernel.newest_installed` and `kernel.running_is_newest` are absent when unknown, e.g. when the
  running kernel is not from a distribution package (WSL, custom kernels).
- `kernel.build` is `uname -v`. Debian kernels end it with the package version they were built
  from (`Debian 6.1.192-3 (2026-11-20)`), Ubuntu kernels begin it with their upload
  (`#91-Ubuntu`); the matcher compares that, because an upgrade can replace the image of the
  running release in place.
- `kernel.livepatches` lists the live patches loaded into the running kernel, each with its
  `enabled` and `transition` flags. It is empty when none is loaded (no
  `/sys/kernel/livepatch`), and absent when unknown (`/sys/kernel` not readable). A live patch
  closes no finding ([findings.md](findings.md#how-a-host-is-matched)).
- A container runtime that is installed but whose socket is missing reports `failed` (its
  containers are unknown, not absent). Not installed → `skipped`. Podman needs
  `podman.socket` enabled.
- Stopped containers are listed with image reference and digest; their packages can only be
  read while they run (`inventory.status: skipped`). Non-Debian-based containers are recorded with
  their os-release and `inventory.status: unsupported` — packages are never guessed.
- `containers[].image_meta` holds the versions the container's image declares, from the image
  inspection that also gives the repository digests (`GET /images/{id}/json`; no other endpoint):
  only the variables `HTTPD_VERSION`, `JAVA_VERSION`, `MARIADB_VERSION`, `MYSQL_VERSION`,
  `NGINX_VERSION`, `NODE_VERSION`, `PG_VERSION`, `PHP_VERSION`, `PYTHON_VERSION`, `REDIS_VERSION` and
  `TOMCAT_VERSION` of the image's configuration with a value that looks like a version, and the
  labels `org.opencontainers.image.version`, `.title` and `.ref.name`. Every other entry is skipped
  while the response is decoded: it is never stored, logged or sent ([where.md](where.md#versions-an-image-declares)).
- `runtime.max_rss_kb` is the peak memory (resident set size, KiB) of the collector process when
  collection finished; writing the JSON afterwards is not included.
- `processes[]` groups processes by systemd unit, container or `other`. Other processes (no unit,
  e.g. on hosts without systemd) are grouped by process name (`command`, from
  `/proc/<pid>/comm`, control characters replaced by `?`); beyond 32 names the rest share one
  group without a name. Only executable mappings
  (binaries and shared libraries) are reported. `restart_needed` lists processes that still map a
  deleted file that a package owns today (e.g. a library replaced by an upgrade).

## What is never collected

Command-line arguments of services and processes, container environment variables, file
contents, the variables of an image's configuration other than the allowlisted version variables
above, and container and image labels other than the Docker Compose project/service labels and
the OCI version, title and reference name.

The JSON schema is in [`docs/schema/snapshot.v1.json`](schema/snapshot.v1.json).

## Benchmark

`scripts/bench-containers.sh [N] [KEEP.json]` starts N labelled containers (half `debian:12-slim`,
half `ubuntu:24.04`), times `provenum-collect`, prints the collector summary and removes the
containers again, also on Ctrl-C. With `KEEP.json` the snapshot is kept for analysis; it contains
host data, so do not commit it. It reports peak memory twice: measured from outside with `/usr/bin/time -v`
(package `time`; this is the number limits refer to) and `runtime.max_rss_kb` from the snapshot. Run it as root on a disposable host, never on a production machine:

```sh
make build
sudo scripts/bench-containers.sh 50 bench.json
```

For a throwaway Debian 12 VM with Docker, see [`tools/testvm/hetzner/`](../tools/testvm/hetzner/README.md)
(Terraform/OpenTofu for Hetzner Cloud, billed hourly; destroy it when done).
