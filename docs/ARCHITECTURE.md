# Provenum — Architecture

Status: draft v1 (2026-12-01). Changes to this document go through an ADR in `docs/adr/`.

## 1. Goals and non-goals

**Goals**

- Inventory Linux hosts: OS release, kernel, OS packages, systemd units, containers.
- Answer within seconds where a package, version, image or CVE is present, and whether it is
  affected there ([ADR 0015](adr/0015-inventory-first.md): inventory first, `provenum where`).
- Detect vulnerabilities (distro-correct), EOL status and available newer versions.
- Turn findings into a prioritised, explainable queue of **actions**.
- Offer three interfaces with the same mental model: web UI, MCP server for AI agents,
  and `provenum watch` (a second terminal to follow and approve operations).
- **Agentless by default:** collect via SSH or snapshot upload, so admins see value without
  installing a service on production hosts. Agent mode is optional.
- Optionally execute remediation via typed, allowlisted actions with human approval (agent mode only).
- Scale: 100+ servers and 120+ containers comfortably. Internal **benchmark target** (not a
  user-facing promise until measured): 1,000 hosts / 5,000 containers on one small VM
  (2 vCPU, 4 GB RAM), including container package sets, journal history and feed imports.

**Non-goals (for now)**

- Language-ecosystem scanning inside apps (npm, pip, Go modules) — later, via plugins.
- Kubernetes — later; Docker and Podman first.
- Windows / macOS.
- Being a SIEM, log collector or general monitoring tool (no metrics, no logs).

**Initial platform scope (v0.x):** Debian 11–13 and Ubuntu LTS (22.04, 24.04, 26.04), Docker
and Podman (rootful), systemd. RHEL family and Alpine follow after v0.5.

## 2. Components

Two static binaries (`CGO_ENABLED=0`, amd64 and arm64), built from one module
([ADR 0006](adr/0006-separate-collector-binary.md)):

**`provenum-collect`** runs on inventoried hosts. One-shot local inventory as JSON on stdout,
flags only, no subcommands. It is the single collector entry point used by every mode (SSH runs
it remotely, upload posts its output, the agent will use the same collectors). It links only the
collectors, the snapshot model and the standard library: no SQLite, no SSH or crypto libraries,
no YAML, no server code (enforced by a test).

**`provenum`** is the server and admin CLI, with subcommands:

| Subcommand | Role |
|---|---|
| `provenum server` | Central API, storage, feed sync, matching, actions, operations, web UI |
| `provenum agent` | (later milestone) Runs on each host; collects inventory (read-only), uploads it, receives jobs. It builds on the collector side, not on the server binary; its packaging is decided in its milestone |
| `provenum agent executor` | (later milestone) Optional, separate unit; verifies and executes approved jobs (see §11) |
| `provenum init` | Interactive first-run setup (data dir, admin user, SSH key generation) |
| `provenum ssh-key` | Shows the server's public SSH key and the `authorized_keys` line |
| `provenum tokens recover` | On the server, with the admin password typed on a terminal: a new admin token when none is left (reads the database directly, like `ssh-key`; ADR 0019) |
| `provenum healthcheck` | Checks the local server's `/healthz` (the Docker image's health check) |
| `provenum hosts add/import/list` | Manage hosts; `import --ansible inventory.yml` reads an Ansible inventory |
| `provenum scan [host…]` | Trigger an immediate SSH collection |
| `provenum mcp` | MCP server (stdio) for AI agents; talks to the server API with an `ai` token |
| `provenum watch` | Terminal client: live event stream, approve/reject operations |
| `provenum actions` | CLI view of the action queue (same data as UI level 1); `show ID` level 2, `--raw` level 3 ([actions.md](actions.md#showing-actions)) |

```
 Linux host (×N)                         provenum server                       clients
┌──────────────────────┐   mTLS, out   ┌───────────────────────────┐   ┌───────────────────┐
│ collectors:          │ ────────────► │ agent API  │ UI/public API │◄─►│ web UI (embedded) │
│  os, kernel, dpkg,   │   inventory   │ store (SQLite) + journal  │◄─►│ provenum mcp (AI) │
│  systemd, containers,│ ◄──────────── │ feeds → match → actions   │◄─►│ provenum watch    │
│  needs-restart       │   jobs (poll) │ ops (plans, approvals)    │   └───────────────────┘
└──────────────────────┘               │ events (SSE)              │
                                       └─────────────┬─────────────┘
                                                     │ periodic sync
                                     OSV · Debian/Ubuntu trackers · KEV · EPSS
                                     endoflife.date · container registries
```

The diagram shows agent mode. In the default agentless mode the server pulls the same snapshot
via SSH, or an external tool uploads it (§4.1). Everything right of the arrows is identical.

## 3. Domain model

```
Asset (host)
 └─ Workload (systemd unit | container)
     └─ Component (os package | container image | OS release | kernel)
         └─ Finding (vulnerability | eol | outdated | needs-restart | reboot-required)
              └─ grouped into Action (one fix, many targets)
                   └─ Operation (an execution of an action: plan → approval → run → verify)
```

- **Asset**: a host. Fields: id, hostname, labels, owner, os (id, version, codename), kernel
  (running, newest installed), agent version, last_seen, remediation_enabled.
- **Workload**: a systemd unit (name, state, sub-state, main PID, ExecStart binary, owning package)
  or a container (id, name, image ref, image digest, state, compose project/service, runtime).
- **Component**: an installed thing with a version. OS packages carry binary name, source name,
  version, architecture. Containers have their own component set (packages found in the
  container rootfs) linked to the container workload.
- **Finding**: computed, never uploaded by agents. Types:
  - `vulnerability` (CVE/advisory id, fixed version or `no_fix`, severity, KEV, EPSS)
  - `eol` (product cycle, EOL date, days left)
  - `outdated` (newer version available: patch / minor / major)
  - `needs_restart` (process still maps deleted/replaced libraries or binary)
  - `reboot_required` (running kernel older than newest installed)
- **Finding state** (vulnerability findings move through these states; each transition is journaled):

  | State | Meaning |
  |---|---|
  | `affected` | Installed version is vulnerable; the distro/vendor has **not** published a fix |
  | `fix_published` | The distro advisory names a fixed version, but it is not (yet) installable from this host's configured package sources (e.g. stale apt lists, repo not configured) |
  | `fix_available` | The fixed (or newer) version is installable from the host's configured sources / the registry |
  | `remediated` | A later **successful, fresh** scan shows the fixed version, and no running process still maps the replaced files (`procmaps`; unknown: closed with "restart state unknown") — verified, not assumed |
  | `advisory_removed` | Closed because an accepted feed import no longer lists the advisory for this package and release (e.g. Debian `TEMP-…` replaced by a CVE ID, advisory withdrawn). **Never** counted as fixed ([ADR 0010](adr/0010-finding-states-priority-kernel.md)) |
  | `package_removed` | Closed because a successful scan shows no binary package of the source installed any more. **Never** counted as fixed ([ADR 0010](adr/0010-finding-states-priority-kernel.md)) |
  | `dismissed` | Accepted risk by a user, with reason and expiry date |

  A source-package finding is always mapped to the **installed binary packages** built from that
  source; those binary packages (with target versions) are what an action upgrades.
- **Action**: a group of findings that the **same fix** resolves, across many targets.
  Fields: kind, title, targets, findings, priority (P0–P3), reasons[] (the explainable "why"),
  risk (patch/minor/major, restart/downtime needed), status (open, planned, in_progress, done, dismissed).
  Action kinds — hosts and containers are remediated differently and must never be mixed:

  | Kind | Target | Example |
  |---|---|---|
  | `package-upgrade` | host | Upgrade binary packages of source `openssl` to the fixed version on 12 Debian 12 hosts |
  | `service-restart` | host | Restart 6 services on web-03 that still use replaced libraries |
  | `host-reboot` | host | Reboot 3 hosts running an outdated kernel |
  | `os-migration` | host | Debian 11 support ends in 74 days on 9 hosts — plan migration |
  | `apt-sources` | host | web-01 has no security repository — 3 published fixes not installable (variants `refresh`, `add-security`, `enable-esm`) |
  | `image-refresh` | container (upstream image) | `nginx:1.27` fixed in Debian — pull and recreate 4 containers (a new digest is checked with M5) |
  | `image-version-bump` | container (upstream image) | `postgres:13` track reaches EOL — move to a newer major (breaking) |
  | `image-rebuild` | container (own image) | Base image of `registry.example/app` has fixes — rebuild via your CI/CD; variant `ubuntu-pro` (any image): fixes only Ubuntu Pro has — rebuild with Ubuntu Pro attached, or on a newer base release (M3b PR 7b) |

  Image origin (upstream vs. own) is decided by `images.own` (references or patterns such as
  `registry.example/*`) and by the image having no repository digest (built locally).
  `image-rebuild` actions are informational for Provenum — the fix happens in the user's
  pipeline; Provenum verifies the result after redeploy (docs/actions.md, M3b PR 7).
- **Operation**: one execution of an action with a concrete plan. See §9.

### Coverage — unknown is not absent

For every asset and every collector, Provenum stores a **coverage status**: `ok` (with
last_success), `failed` (with error), `unsupported` (e.g. unknown distro in a container),
`stale` (no successful run for longer than the threshold). Rules:

- Data from a collector that did not succeed is **never** interpreted as "removed".
  Previous data is kept and marked with its age.
- Findings on stale data stay open and are flagged as stale; they never auto-resolve.
- `remediated` requires a fresh `ok` run of the relevant collector after the change.
- The UI and MCP show coverage gaps explicitly ("container scan failing on db-02 for 3 h").

### Journal

Every inventory change is stored as a journal entry: `(asset, workload?, component, change: added|removed|changed, old_version, new_version, observed_at)`.
The first successful run of a section records one `baseline` entry instead of one `added` entry
per item ([ADR 0007](adr/0007-ingest.md)).
This powers "what changed since yesterday?", "when was openssl patched everywhere?", and
compliance evidence export (e.g. for NIS2 audits) later.

## 4. Data collection

### 4.1 Collection modes

All modes run the same collectors (`provenum-collect`) and deliver the same snapshot (§4.4).
The mode is chosen **per host**; one installation can mix modes.

| Mode | How | Needs on target | Can | Use for |
|---|---|---|---|---|
| **SSH temporary** | Server copies `provenum-collect` for the host's arch (amd64/arm64, shipped in the server package under `/usr/lib/provenum/collectors/` with `SHA256SUMS`, same version as the server) to a private temp dir, verifies the checksum, runs `sudo <bin>`, reads JSON from stdout, deletes the binary | SSH user with sudo for that binary | read | Trying Provenum in minutes, no installation |
| **SSH installed** (recommended agentless) | Package `provenum-collect` installed (one binary, no service, no user). The server's key is pinned to one command in `authorized_keys`: `restrict,command="sudo /usr/bin/provenum-collect"` + a sudoers rule for exactly that binary **without arguments**: `provenum-collect ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""` (user `provenum-collect`; hosts set up before 2026-12-22 keep `provenum`, ADR 0019) | package + key line + sudoers line (Ansible role `provenum_target` sets up all three) | read | Production agentless — a stolen server key yields inventory only, no shell, no flags |
| **Upload** | Any tool runs `provenum-collect` and POSTs the JSON to `/api/v1/snapshots` with an `ingest` token bound to that host | binary + a way to run it (Ansible, cron, CI) | read | Teams with existing automation; hosts the server cannot reach |
| **Agent** (later milestone) | Permanent service, outbound mTLS, event-driven triggers | package + service | read + remediation | Remediation, unreachable networks, near-real-time changes |

SSH details: dedicated user (`provenum`), Ed25519 keys generated by `provenum init` and encrypted
at rest, **strict host key verification** (import `known_hosts` or explicit fingerprint
confirmation — never silent trust-on-first-use), per-host timeouts, a bounded worker pool,
jittered schedule (default every 15 min). Temp mode must handle `noexec` on `/tmp` (use a private
dir under the user's home or `/var/tmp`, configurable) and verify the binary checksum after copy.
An unreachable host marks all its collectors `failed` → coverage rules apply (§3), nothing is
treated as removed.

Forced command details: `restrict` (OpenSSH ≥ 7.2) disables port, agent and X11 forwarding and
the PTY in one keyword and also covers options added to OpenSSH later. `command=` makes sshd run
exactly that command whatever the client asks for. The empty argument list `""` in sudoers lets
sudo run the binary only without arguments, so even a stolen key cannot pass `--root` or
socket paths. `provenum-collect` itself rejects positional arguments.

Ansible import: `provenum hosts import --ansible inventory.yml` reads hosts, groups and
`ansible_host`/`ansible_user`/`ansible_port`; groups become labels. A ready-made Ansible role
`provenum_target` creates the `provenum-collect` user, installs the `provenum-collect` package, and writes
the pinned key line (`restrict,command="sudo /usr/bin/provenum-collect"`) and the sudoers rule
(`provenum-collect ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""`, validated with `visudo -cf`). The user is
not `provenum`, the server's own user, so that a server can inventory its own machine (ADR 0019).

**No remediation over SSH.** The safety model (signed jobs, nonce, expiry, local allowlist,
verifying executor) depends on a local component; over SSH the server would effectively hold
root shells on every host.

### 4.2 Agent mode lifecycle (optional, later milestone)

1. **Enrollment:** `provenum agent enroll --server https://provenum.example --token <one-time token>`.
   Agent generates an Ed25519 key, sends a CSR + token, receives a client certificate signed by
   the server's internal CA. Stored under `/var/lib/provenum/`. Tokens are single-use, expiring.
2. **Collection loop:** full collection every 15 min (configurable) with ±20 % jitter, plus an
   immediate run when `/var/lib/dpkg/status` changes (inotify, debounced 30 s) or a container
   starts/stops (Docker events, debounced).
3. **Upload:** the agent computes a hash of the normalised snapshot. If unchanged since the last
   accepted upload, it sends only a heartbeat. Otherwise it sends the full snapshot gzip-compressed
   (typically 20–60 KB). The server diffs against the stored state and writes journal entries.
4. **Job loop:** long-poll `GET /api/agent/v1/jobs` (only if remediation is enabled on this host)
   and hand jobs to the local executor via unix socket; the executor reports step results back.

`provenum-collect` needs root in every mode (to read `/proc/<pid>/root`, `/proc/*/maps`, the
Docker socket) — hence sudo for exactly that command in SSH modes. For agent mode ship a
hardened systemd unit (`ProtectSystem=strict` with explicit `ReadWritePaths`, `NoNewPrivileges`,
`PrivateTmp`, etc.) that is relaxed only where remediation requires it.

### 4.3 Collectors

Collectors live in `internal/collect` and never know which mode runs them.
Every collector takes a filesystem root and injectable interfaces (command runner, D-Bus,
HTTP client for the container socket) so it can be tested with fixtures.

| Collector | Source | Output |
|---|---|---|
| `osrelease` | `/etc/os-release` | id, version_id, codename, pretty name |
| `dpkg` | `/var/lib/dpkg/status` (parse directly; do not shell out) | packages: name, source name + source version (from `Source:` field, default = name/version), version, arch, status |
| `dpkgfiles` | `/var/lib/dpkg/info/*.list` | index path → package (used to map unit binaries to packages) |
| `kernel` | `uname -r` equivalent (`/proc/sys/kernel/osrelease`), installed `linux-image-*` packages, `/var/run/reboot-required` | running kernel, newest installed, reboot_required |
| `systemd` | D-Bus: list units (services, timers), properties `ActiveState`, `SubState`, `MainPID`, `ExecStart`, `FragmentPath` | units with owning package (via ExecStart path → dpkgfiles index) |
| `containers` | Docker/Podman Engine API on the unix socket: list containers, inspect (image, digest, `State.Pid`, labels incl. `com.docker.compose.project/service`) | container workloads |
| `containerpkgs` | Read package DB **through `/proc/<State.Pid>/root/`** (e.g. `.../var/lib/dpkg/status`, `/etc/os-release`). Works for Docker (overlay2 and containerd image store), Podman and containerd without pulling images. | per-container OS + packages. Unsupported distro in container → record `unsupported` with os-release info, no guessing |
| `aptsources` | `/var/lib/apt/lists/*_Packages`, `/etc/apt/sources.list*` (read files only — never run `apt-get update`; suites only, never URIs) | candidate versions per binary package from the configured sources + age of the lists (mtime). Basis for `fix_published` vs `fix_available` |
| `procmaps` | `/proc/*/maps` and `/proc/*/exe` | (a) files **in use** by running processes (executables **and** shared libraries) → mapped to packages via `dpkgfiles`; (b) mapped files marked `(deleted)` → processes needing restart. Each process is attributed to a systemd unit (via `/proc/<pid>/cgroup`) or container. The scan's own processes (the collector and its ancestors started at most 10 min before it: `sudo`, the session's `sshd-session`) are left out. Each process's start time (`/proc/<pid>/stat`, `btime` of `/proc/stat`). This pass is the one process → package attribution (ADR 0017) other collectors read |
| `dpkglog` | `/var/log/dpkg.log`, `dpkg.log.1`, `dpkg.log.N.gz`; `/etc/localtime` | upgrades (time unpacked, from, to) of the packages whose replaced files a host process maps, and since when the log is complete: which version a process started before an upgrade still runs (restart gap, ADR 0010) |
| `privileged` | `lstat` and `security.capability` of the files the `dpkgfiles` index names, outside data trees | package files that start with raised privileges: setuid or setgid bit (`sudo`, `pkexec`) or file capabilities (`ping`: `cap_net_raw`); unreadable capabilities count as privileged. "Not in use" never downgrades their findings, since `procmaps` sees only what runs at scan time |

"Running" / "in use" is decided by `procmaps`, not only by a unit's ExecStart binary: a vulnerable
`libssl3` loaded by nginx counts as in use even though nginx's binary belongs to another package.

Rules: bounded resource use (scan `/proc` with a concurrency limit), hard timeout per collector.
A failing collector reports `status: failed` with the error in the snapshot but never aborts the
whole run, and its section is omitted (not sent empty).

### 4.4 Snapshot format (any mode → server)

JSON, versioned (`"schema": 1`). Top-level: `agent`, `collectors[]` (name, status
`ok|failed|unsupported|skipped`, error, warnings, duration — **mandatory**), `host` (identity, os,
kernel), `packages[]`, `apt_lists[]` + `available[]` (versions of installed packages present in
apt's lists — no pin/priority evaluation yet), `units[]`, `containers[]` (each with its own
`inventory`: `os`, `packages[]` and its own status), `processes[]` (in-use files, restart
needed, grouped by workload), `collected_at`. Define it in `internal/model` with Go types; the
JSON schema is generated from those types and committed to `docs/schema/snapshot.v1.json`
(`make schema`; a test fails when it is out of date).

A section whose collector did not succeed is **omitted**; an empty list (`[]`) means the
collector succeeded and found nothing. Package references inside the snapshot use dpkg's
`name:arch` form.

**Host identity:** the snapshot carries `hostname`, `machine_id` (`/etc/machine-id`) and `boot_id`.
`machine_id` is **not guaranteed unique** — cloned VMs and golden images frequently share it.
Nothing may assume it is unique; the server treats it as one identity hint among others
(configured host record, SSH host key, ingest token binding) and must detect and surface
duplicates instead of merging assets silently.

## 5. Server

### 5.1 Storage

SQLite (WAL, `busy_timeout`, single writer goroutine for ingest). Tables (indicative):
`assets, workloads, components, journal, advisories, advisory_affected, kev, epss, eol_products,
eol_cycles, registry_tags, findings, actions, action_targets, operations, operation_steps,
events, users, sessions, api_tokens, agent_certs, settings`.

Retention: journal kept 400 days by default; events 30 days; scan runs 7 days (`scan_history`,
each host's latest run always kept). The **latest raw snapshot of every host is kept for the
life of the host**, also after ingest: findings and actions can be recomputed from it (matcher
fixes, new feed data, M3) without contacting the host. A failed scan never replaces it.

**Ingest rules** ([ADR 0007](adr/0007-ingest.md)): diff and journal only the sections whose collector reported `ok`. For `failed`
sections keep the previous state and update coverage. A section becomes `stale` after 3 missed
successful runs (configurable); an asset becomes `stale` when not seen for 24 h. Containers that
disappear from a successful `containers` run are journaled as removed; containers missing because
the collector failed are not.

### 5.2 Feeds

All feeds sync on a schedule into local tables; matching never calls the network. Each feed
records `last_success`, `last_error`, item count — visible in the UI (data freshness is a
trust signal). An **offline bundle** (`provenum feeds export/import`) supports air-gapped setups; it
contains no Debian tracker data until that data's licence is clarified (ADR 0011).
Feed data is untrusted input: size limits, fuzz-tested parsers, and a bad or incomplete fetch never
replaces the last good data ([ADR 0011](adr/0011-feed-data-is-untrusted.md)). Sources, supported
releases and data licences: [ADR 0009](adr/0009-advisory-sources.md). Operation:
[feeds.md](feeds.md).

| Feed | Use | Notes (verify format before implementing) |
|---|---|---|
| Debian Security Tracker JSON | The only Debian advisory source: per release status, fixed version, urgency, `no-dsa` / `ignored` / `postponed` reason | ADR 0009. OSV.dev is not used for Debian: its Debian data comes from the tracker without the no-dsa reasons |
| Canonical OSV data (`UBUNTU-CVE-*`, `USN-*`, `LSN-*`) | Ubuntu advisories incl. Ubuntu Pro ecosystems, Ubuntu priority | ADR 0009. From Canonical (`security-metadata.canonical.com/osv`), not the osv.dev copy. Feed `ubuntu-osv`: only the `UBUNTU-CVE` records, LTS releases' standard and Pro ecosystems; not FIPS, Realtime, BlueField or interim releases (ADR 0009 amendment of 2026-12-19) |
| CISA KEV (JSON) | Actively exploited flag | Daily |
| FIRST EPSS (daily scores) | Exploit probability | Daily |
| endoflife.date API (v1) | Distribution support dates for OS releases; upstream EOL for upstream-installed software and official images (nginx, postgres, php, node, …) | Map image names to products via `internal/server/feeds/eol_map.yaml`. Never use upstream EOL to create actions for distro-packaged software (§5.3) |
| Debian `debian-security-support` data | Packages with limited or ended security support within a Debian release | Distinguishes "distro still patches it" from "distro stopped" |
| OCI registries (Distribution API `/v2/<name>/tags/list`, manifest HEAD for digests) | Newer tags, digest drift for the same tag | Cache per image repository (not per container), respect rate limits (Docker Hub!), exponential backoff, optional credentials |

### 5.3 Matching

- OS packages: match on `(ecosystem = Debian:<release> | Ubuntu:<release>, source package name)`.
  Compare the installed **source version** to the fixed version using Debian version semantics
  (`go-deb-version`). Fixed → no finding. Not fixed, fix exists → `vulnerability` finding with
  `fixed_version`, state `fix_available` only when the `aptsources` candidate is ≥ the fix,
  otherwise `fix_published` with its reason ([ADR 0010](adr/0010-finding-states-priority-kernel.md)).
  When Provenum cannot decide reliably, the finding is flagged `unconfirmed` with a reason and
  creates no action. The kernel is compared by its **running** version (ADR 0010). No fix in the distro → state `affected`, which goes to **No fix yet** (until ADR 0015: the watchlist), not the
  action queue — **except** when it is in KEV: then it is also shown prominently on the summary
  (level 0), because "no fix" does not mean "no urgency". On level 0 it is a count per package
  and its hosts; the CVEs and CISA's mitigation hints are evidence (level 3, §6,
  [ADR 0014](adr/0014-actions-and-counts-before-cves.md)).
- Containers: same matcher (from v0.1), using the container's own os-release and packages, but
  findings lead to container action kinds (`image-*`), never to `package-upgrade`.
- **EOL vs. distribution support** — three different things, never conflated:
  1. *Distribution support*: is the OS release (e.g. Debian 11, Ubuntu 22.04) still receiving
     security updates (incl. LTS phases)? → drives `os-migration`. A Debian release past its LTS
     with Freexian ELTS sources configured is still updated: coverage gap "ELTS active, no
     advisory data", no `os-migration` ([ADR 0009](adr/0009-advisory-sources.md)).
  2. *Distro-packaged software* (e.g. `php8.2` from Debian): supported as long as the distro
     release supports it (check the distro's security support status, e.g. Debian's
     `debian-security-support` limitations). **Upstream EOL alone never creates an action here**;
     it is shown as information at level 3.
  3. *Upstream-installed software* (official container images, manually installed binaries):
     upstream EOL from endoflife.date applies → `image-version-bump` or an info finding.
- Outdated: OS packages — candidates from `aptsources`; containers — newer tags in the same
  track and digest drift; classify `patch | minor | major`.
- Matching is incremental: recompute findings for an asset when its snapshot changes; recompute
  affected assets when a feed delta arrives (index advisories by source package).

### 5.4 Actions and priority

Grouping keys (one per action kind, see §3). The set of hosts is never part of a key: an action
keeps its ID when hosts join or leave it (decided 2026-12-07).
- `package-upgrade:<ecosystem>:<source>` → one action per ecosystem and source package; its
  targets are the hosts where apt offers a fix (`fix_available`). When the candidate does not fix
  every open advisory of the source on its targets, the action says so: "closes 2 of 3 CVEs",
  with the reason for each one not closed (no fix yet, fix not installable)
- `service-restart:<asset>` / `host-reboot:<asset>`
- `apt-sources:<variant>:<asset>` → one per host and cause that keeps published fixes from being
  installable (`refresh`, `add-security`, `enable-esm`), with the priority of the host's
  `fix_published` findings (ADR 0010, decided 2026-12-08)
- `os-migration:<os>:<release>`
- `image-refresh:<repo>:<tag>` / `image-version-bump:<repo>:<from-track>` / `image-rebuild:<repo>`
- `image-rebuild:ubuntu-pro:<repo>[:<tag>]` → the fixes only Ubuntu Pro has in an image's
  containers, keyed like the image's other action (upstream with the tag, own without)

Priority (simple, explainable, deterministic; tune later via ADR). An action has the highest
priority of the findings it resolves:

> **Changed by [ADR 0015](adr/0015-inventory-first.md) (2026-12-13, made in M4 step 2):** only
> alerts (P0, P1) are shown as actions at levels 0 and 1: KEV (P0), the operator's watchlist (P1,
> step 2.2), EPSS ≥ `alerts.epss_min` (default 0.5) on packages in use, privileged or of unknown
> use (P1), OS support ended (P1). Debian urgency `high` is a reason only. Everything else is a
> routine update, one line per host and one for the fleet; its P2 and P3 actions are still
> computed and order the routine detail. Done in step 2.1 (2026-12-13); the watchlist class in
> step 2.2 (2026-12-13): a watched CVE or package with an open finding is at least P1, never
> lowered by use.

- **P0**: a vulnerability in CISA KEV — always, in use or not, fix or not (decided 2026-12-07:
  flaws in sudo, pkexec, cron jobs or other programs that do not run all the time are exploited
  exactly when they are started; procmaps only sees what runs at scan time).
- **P1**: EPSS ≥ `alerts.epss_min` (default 0.5) on a package in use, privileged or of unknown use
  (until ADR 0015: EPSS ≥ 0.1, Ubuntu priority critical/high or Debian urgency high); distribution
  support already ended (`os-migration`) — serious, but not the same urgency as active exploitation. No
  NVD/CVSS feed for now; Debian `unimportant` and Ubuntu `negligible` cap at P3 unless in KEV
  ([ADR 0010](adr/0010-finding-states-priority-kernel.md)).
- **P2**: other fixable vulnerabilities; support ending within 90 days; `image-version-bump` for
  upstream EOL.
- **P3**: everything else (minor/patch outdated; restarts and reboots no finding waits for).

"Not in use" lowers a finding by one level (P2 → P3; P1 needs use since ADR 0015) only when it is not in KEV, its
packages are known not to be loaded by a running process (`procmaps`) **and** known to hold no
privileged program (setuid, setgid or file capabilities; collector `privileged`). When either is
unknown, nothing is lowered. Only one level: not in use is not "not exploitable".
Within the same priority, use orders the actions (more targets using it first).

A finding whose fix is installed but not yet loaded leads to `service-restart` (a restart) or
`host-reboot` (the kernel), with the finding's priority: a KEV fix not restarted is P0.

"In use" means: loaded by a running process outside containers (`procmaps`) or part of a running
container. Each action carries `reasons[]` strings explaining exactly why it got its priority,
including what it could not be based on (KEV or EPSS data missing or stale).

**Context modifiers (from M5, via asset labels):** `env` (prod/staging/dev), `exposure`
(public/internal), `criticality` (high/normal/low). Rules stay explainable, e.g. "P1 → P2 because
env=dev". Operational impact (restart/downtime needed) is shown next to priority, not mixed into it.

## 6. Interfaces and progressive disclosure

All interfaces expose the same four levels.

**Actions and counts first (principle, [ADR 0014](adr/0014-actions-and-counts-before-cves.md)).**
Levels 0 and 1 show only actions and counts: packages, hosts or their number, priorities and the
reasons for them, but no single CVE or other advisory ID. Level 2 shows the targets of an action
and what changes there. Single advisories appear from level 3 on. This holds for every interface
and for the API responses of each level, since an AI agent reads the JSON. How far the actions
condense the findings is measured ("N open findings → M actions", `docs/benchmarks.md`).


| Level | Content | UI | CLI | MCP |
|---|---|---|---|---|
| 0 Summary | One sentence + counts: open actions by priority, EOL soon, data freshness | Home header | `provenum actions --summary` | `fleet_summary` |
| 1 Action queue | Cards: title, impact, priority + reasons, risk | Home list | `provenum actions` | `list_actions` |
| 2 Affected assets | Targets of an action, what runs there, restart needed? | Action detail | `provenum actions show <id>` | `get_action`, `get_asset` |
| 3 Evidence | Advisories, exact versions, changelog links, raw snapshot excerpt, journal | Expandable panels | `--raw` | `explain_finding` |

UI principles: the default screen answers "what do I do today?" within 3 seconds, and the search
"where does it run, am I affected?" ([ADR 0015](adr/0015-inventory-first.md); `provenum where`, `GET /api/v1/where`,
the search field in the header: [where.md](where.md)), leading to levels 2 and 3; details only on
demand; no CVE tables on the home screen; every number is clickable down to evidence; dark mode;
keyboard navigation. Additional views: Assets (host → units/containers → components; [assets.md](assets.md)), Journal
(what changed), No fix yet (no fix available; until ADR 0015 the watchlist), Feeds (freshness), Settings.

## 7. Public API

- `/api/v1/...` JSON REST for UI, CLI, MCP and watch. Auth via session cookie (UI) or bearer
  token (CLI/MCP/watch).
- `/api/v1/events` Server-Sent Events stream (operations, approvals, new P0/P1 actions, feed status).
- Token scopes: `read`, `plan` (create/submit plans), `approve` (human only), `admin`. Web UI
  sessions of admin users also carry `host-setup`, which no token can carry (add a host and
  confirm its first key, discard one never confirmed nor scanned; ADR 0019).
  **`ai` tokens are created with `read`+`plan` only and the server rejects any attempt to
  grant `approve` to them.** Approval endpoints additionally require an interactive human
  session (UI session or `watch` login with password/OIDC), not just a scope.
- OpenAPI spec generated or hand-maintained in `docs/api/openapi.yaml`.

## 8. MCP server

`provenum mcp` speaks MCP over stdio (Streamable HTTP later) and calls the public API with an
`ai` token from config/env.

Tools (names stable, descriptions written for LLMs, outputs compact and level-appropriate):

| Tool | Scope | Purpose |
|---|---|---|
| `fleet_summary` | read | Level 0 summary |
| `list_actions` | read | Level 1 queue, filters: priority, label, asset, kind |
| `get_action` | read | Level 2 targets + reasons |
| `get_asset` | read | Host with workloads, components, findings |
| `explain_finding` | read | Level 3 evidence for one finding, incl. why it matters *here* |
| `check_versions` | read | Current vs. available versions and EOL for a product/image/package |
| `search_journal` | read | What changed, when, where |
| `plan_action` | plan | Create a plan (steps, canary, health checks, rollback, risk) — no execution |
| `submit_plan` | plan | Submit plan → status `awaiting_approval`; returns operation id |
| `get_operation` | read | Status, step results, pending questions |

There is deliberately **no** `approve_*` tool. When an operation needs a human decision, the
tool result says so and points to `provenum watch` / the UI.

Resources: `provenum://asset/{id}`, `provenum://action/{id}` (read-only views).

## 9. Operations (remediation)

State machine: `draft → awaiting_approval → approved → running → (paused_for_approval ↔ running)
→ verifying → succeeded | failed | rolled_back | rejected | cancelled`.

A plan consists of typed steps only:

| Step type | Agent behaviour |
|---|---|
| `apt_upgrade` | `apt-get install --only-upgrade <pkg>=<version>` for an explicit package list, non-interactive, with dpkg lock handling |
| `service_restart` | restart named systemd units via D-Bus |
| `compose_recreate` | pull image and recreate one compose service in a known project directory |
| `container_recreate` | pull and recreate a standalone container with identical config (later) |
| `reboot` | scheduled reboot (requires explicit separate approval) |
| `pre_hook` / `post_hook` | run an **admin-configured, named** hook script from `/etc/provenum/hooks.d/` (e.g. snapshot) — never script content from the server |
| `health_check` | unit active, HTTP 200 on configured URL, container healthy |

Rollout: canary target first → health check → pause for approval (configurable) → batches.

**Rollback is best-effort and labelled as such** in UI, CLI and MCP: package downgrade to the
previous version when still available, compose recreate with the previous digest, plus `pre_hook`
snapshots if configured. A downgrade does not undo data migrations or config changes made by
package scripts — the only reliable rollback is a snapshot taken by a `pre_hook`. Every step emits events.

**Plan integrity:**
- Plans are **immutable** once submitted. The plan is canonicalised and hashed (SHA-256).
- An approval is bound to the plan hash, the exact target list and the exact target versions.
  Any change (new target, different version) creates a new plan that needs a new approval.
- Jobs are signed by the server (Ed25519) and carry `operation_id`, `step_id`, plan hash,
  target asset id, a unique nonce and an expiry (default 15 min). The executor verifies the
  signature, rejects expired jobs, and records nonces to reject replays.
- The executor rejects job types it does not know or that are disabled in its local config
  (`/etc/provenum/agent.yaml`: `remediation.allowed_steps`). Local config wins over server.

## 10. `provenum watch`

Terminal client subscribed to the SSE stream. Shows a live log of operations and highlights
pending decisions:

```
14:02  ai     plan #42: openssl upgrade on 12 hosts (group web)
14:02  run    step 1/3 canary web-03 …
14:03  ok     web-03: upgraded, 4 services restarted, health checks green
14:03  ?      approval required: roll out to 11 more hosts
              [a] approve  [r] reject  [d] diff  [l] logs
```

Login is interactive (password or OIDC device flow later). Start with a line-based UI; a richer
TUI (bubbletea) is optional later.

## 11. Security model

- mTLS agent ↔ server; internal CA; certificate rotation; revoke on asset delete.
- **Privilege separation on the host** (separate processes):
  - `provenum agent` = **collector**: read-only, talks to the server, cannot execute anything.
    Investigate running with reduced capabilities instead of full root (e.g.
    `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE` for `/proc/<pid>/root`) and document the result in an ADR.
    Docker socket access is inherently powerful — document this clearly for users.
  - `provenum agent executor` = **executor**: separate systemd unit, installed/enabled only when
    remediation is turned on. Receives jobs via a local unix socket from the collector process,
    verifies them itself (signature, nonce, expiry, local allowlist) — it never trusts the
    collector, so a compromised collector cannot trigger changes.
- Remediation opt-in per host on **both** sides (server flag and agent local config).
- **SSH modes:** dedicated user, keys encrypted at rest, strict host key verification, pinned
  forced command (`restrict,command=…`) + single-binary sudoers rule without arguments in
  "SSH installed" mode, a separate minimal collector binary on targets (ADR 0006), separate credentials per
  purpose. The SSH temporary mode is documented as an evaluation mode (broader privileges).
  SSH access is read-only by design — there is no remediation path over SSH.
- **Upload mode:** `ingest` tokens are bound to one host and can only submit snapshots.
- No arbitrary command execution anywhere. Typed steps only.
- AI tokens cannot approve (scope + interactive session requirement).
- Audit log for every approval, rejection, token creation, setting change.
- Passwords: argon2id. Sessions: HTTP-only, SameSite=strict cookies. CSRF protection on UI API.
- Secrets (registry credentials) encrypted at rest with a server key.
- Supply chain: reproducible builds, signed releases (cosign), SBOM per release, `govulncheck` in CI.

## 12. Scale and performance

- SSH pull: worker pool (default 32 concurrent). At ~5 s per host, 1,000 hosts take ~3 min per
  round — well inside a 15-min interval. Connections are not kept open between rounds.
- Agent/upload: 1,000 hosts × 1 request / 15 min ≈ 1.1 req/s; unchanged snapshots → heartbeat only.
- ~2,000 packages per host → ~2 M component rows at 1,000 hosts; matching indexed by
  `(ecosystem, source)`; full recompute target < 30 s, incremental per asset < 200 ms.
- `tools/loadgen` simulates N agents with realistic, randomly drifting snapshots (incl. container
  package sets). CI runs a small scale test (100 agents); a manual benchmark measures
  1,000 hosts / 5,000 containers including journal growth and a full feed import. Only measured
  numbers go into the README.
- UI API endpoints for levels 0–1 must respond < 200 ms at design-target scale (precomputed
  action table, pagination everywhere).

## 13. Configuration

- Server: `/etc/provenum/server.yaml` + env overrides (`PROVENUM_*`). Listen address, TLS,
  data dir, feed schedules, registry credentials, retention.
- Hosts: stored in the database (managed via CLI/UI/import), each with collection mode, SSH
  address/user/port, labels, owner.
- Agent: `/etc/provenum/agent.yaml`: server URL, intervals, enabled collectors,
  remediation settings, hook allowlist.

## 14. Extensibility (after v1)

Plugin interface for additional component types (language packages, Kubernetes, appliances) and
feeds. Keep collector and feed interfaces small and stable to make this possible.
