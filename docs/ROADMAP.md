# Provenum — Roadmap

Work top to bottom. A milestone is done only when all its acceptance criteria are met.
Tick checkboxes as items land. Scope changes go through an ADR.

First public release (v0.1) = inventory + correct findings + actions + a minimal web UI,
so users immediately see *why* Provenum is worth running next to their existing tools.

---

## M0 — Repository bootstrap

- [x] Fresh Go module `github.com/ropslabs/provenum`, Apache 2.0 `LICENSE`, `README.md` (short: what, status "pre-alpha", quickstart placeholder)
- [x] Layout as in `CLAUDE.md`; `cmd/provenum` with cobra root + `version` subcommand (build info via ldflags)
- [x] `Makefile`: build, test, lint, vuln, run-server
- [x] `.golangci.yml` (sensible strict defaults), `.editorconfig`
- [x] GitHub Actions CI: build, `go test -race`, golangci-lint, govulncheck on push/PR
- [x] `docs/adr/0001-record-architecture-decisions.md`, `docs/adr/0002-clean-rebuild-from-x3f.md` (0003 frontend already exists)

**Acceptance:** `make build test lint vuln` green locally and in CI; `./bin/provenum version` prints version, commit, date.

---

## M1 — Collectors (`provenum collect`, local, no server)

Goal: `sudo provenum collect` produces a correct, complete JSON snapshot on a
Debian/Ubuntu host with Docker. This is the first useful thing and the foundation for everything.

- [x] `internal/model`: snapshot types (schema v1) incl. mandatory per-collector status; JSON schema generation to `docs/schema/snapshot.v1.json`
- [x] Collector framework: interface, per-collector timeout, status `ok|failed|unsupported|skipped`, failed sections omitted (not empty); injectable fs root / command runner / D-Bus / HTTP
- [x] `osrelease` collector + tests (fixtures: Debian 11/12/13, Ubuntu 22.04/24.04/26.04)
- [x] `dpkg` status parser (binary name, `Source:` name and version incl. `Source: name (version)` form, version, arch, status) + tests with real status-file fixtures
- [x] `dpkgfiles` path → package index
- [x] `aptsources`: candidate versions from `/var/lib/apt/lists/*_Packages` + lists age (read-only, never `apt-get update`)
- [x] `kernel` collector: running kernel, newest installed `linux-image-*`, `reboot-required`
- [x] `systemd` collector via D-Bus: services + timers, state, MainPID, ExecStart → owning package
- [x] `containers` collector: minimal Engine API client over unix socket (Docker; Podman socket path configurable), list + inspect, compose labels
- [x] `containerpkgs`: read os-release + dpkg status via `/proc/<pid>/root`; unsupported distros recorded as `unsupported` without guessing
- [x] `procmaps`: in-use executables and shared libraries → packages; deleted mapped files → restart needed; attribution to unit (cgroup) or container
- [x] `provenum collect [--pretty]` (JSON to stdout; the single collector entry point for all modes)
- [x] Integration test in CI: run the collectors inside `debian:12` and `ubuntu:24.04` containers against their own filesystem (no host modification)
- [x] Test: a deliberately failing collector yields `status: failed` and an omitted section, other collectors unaffected

**Acceptance:** on a real test host, output lists all packages (count matches `dpkg-query -W | wc -l`), all running services with owning package where resolvable, all containers with their packages, and libraries in use by running services; runtime < 5 s with 50 containers; unit test coverage of parsers ≥ 80 %.

*Acceptance status:* **met on 2026-12-03** — commit `d76b177`, run as root on a Hetzner Cloud
`cx23` VM in `nbg1` (2 vCPU, 4 GB RAM; Debian 12, kernel 6.1.0-57-amd64, Docker 29.10.1) created with
`tools/testvm/hetzner`. Raw outputs stayed on the VM.

| Criterion | Measured |
|---|---|
| All packages | 396 in snapshot = 396 from `dpkg-query -W` (name, arch and version identical) |
| Running services with owning package | 15 of 15 running services, each with binary and unit-file package; binary owner matches `dpkg -S` |
| All containers with their packages | 50 of 50 `inventory: ok` with digest; 88 packages (`debian:12-slim`) and 92 (`ubuntu:24.04`) = `dpkg-query -W` in the image; 50 of 50 process groups attributed to the right container |
| Libraries in use by running services | every running service has a process group; 87 mapped files cross-checked with `dpkg -S`, 0 mismatches (42 via merged-`/usr` alias) |
| Restart needed | `apt-get install --reinstall libnuma1` → `qemu-guest-agent.service` reported with `libnuma.so.1.0.0` (`libnuma1:amd64`); after `systemctl restart` the entry is gone |
| Runtime < 5 s with 50 containers | 1.94 s / 1.84 s / 1.76 s wall (3 runs, `scripts/bench-containers.sh 50`) |
| Parser coverage ≥ 80 % | 91.3–98.2 % per parser file, 90.0 % for `internal/collect/...` |

Data point for M2 (not an M1 criterion): 120 containers, 2.71 s / 2.62 s / 2.66 s wall; all 120
inventories ok. Collector times in run 1: `aptsources` 2,618 ms, `containerpkgs` 1,349 ms,
`containers.docker` 971 ms, `systemd` 516 ms, `dpkgfiles` 226 ms, `procmaps` 76 ms.

Open points:

- `aptsources` dominates the runtime (1.4–1.9 s with 50 containers, 2.6 s with 120) because it
  scans every apt list on each run (it keeps only installed packages, but still has to read the
  lists in full). Candidate fix: cache the parsed result per list, keyed by file size and mtime,
  since lists change only on `apt-get update`.
- With 120 containers the container chain (`containers.docker` → `containerpkgs`, about 2.3 s) is
  nearly as long as `aptsources`; it scales linearly with running containers.
- Peak memory (RSS) of `provenum collect` was not measured; record it with the M2 benchmarks.

---

## M2 — Server, auth, agentless collection, ingest, journal

Decisions taken before starting (2026-12-03) are recorded in the items below.

- [x] `aptsources` speed-up with `collect` staying strictly read-only: profile with pprof, restrict parsing to the fields that are needed. Only if that is not enough: a per-list cache keyed by path, mtime, size and provenum version, used only when directory and file are owned by root and not group/world-writable, written atomically (temp file + rename). The SSH temporary mode never has a cache. *Done without a cache: 4.9× faster on the dev host (610 → 125 ms for 150 MB of lists), output unchanged; VM numbers go into `docs/benchmarks.md` with the M2 acceptance*
- [x] Container chain (`containers.*` → `containerpkgs`): deduplicate package reads per (image ID, size + mtime of the container's dpkg status) **within one run only**; never per digest alone (containers can install packages)
- [x] `runtime.max_rss_kb` in the snapshot (peak RSS of the `collect` process); `scripts/bench-containers.sh` prints it next to the external measurement (`/usr/bin/time -v`) and flags a difference above 10 %
- [x] Untrusted container roots: separate host/container limits for dpkg data from measured real data, plus one memory budget shared by all container workers of a run (`--container-budget-mib`, default 128 MiB); fuzz tests for deb822, dpkg status and os-release (`make fuzz`)
- [x] Separate collector binary (ADR 0006): `cmd/provenum-collect` (flags only, collectors + model + stdlib; dependency allowlist enforced by a test) and `cmd/provenum` (server and admin CLI, `collect` removed); `make collectors` cross-builds amd64/arm64 with `SHA256SUMS`; govulncheck per binary in CI
- [x] `provenum server` with config file + env, slog, graceful shutdown, `/healthz`; starts without embedded UI and says so. Listens on 127.0.0.1 by default; optional TLS; refuses a non-loopback address without TLS unless `insecure_http: true` (`docs/server.md`)
- [x] SQLite store behind interface, embedded migrations, WAL, single writer (one write connection, `BEGIN IMMEDIATE`; ingest tables follow with the ingest item)
- [x] **Authentication from day one:** admin bootstrap, API tokens with scopes (`read`, `plan`, `approve`, `admin`, host-bound `ingest`), stored hashed, fixed kind prefix + checksum for secret scanners (`pvn_usr_`, `pvn_ai_`, `pvn_ing_`); no unauthenticated endpoints except `/healthz`. CLI takes the token from `PROVENUM_TOKEN` or `~/.config/provenum/cli.yaml` (created 0600; warn if permissions are too open). *Token kinds and scope rules enforced at creation, on every use and by database constraints; token API with audit log; `provenum login` / `whoami`; the CLI sends tokens over plain HTTP only to loopback*
- [x] `provenum init`: data dir, admin user (argon2id), one-time admin token, SSH key generation encrypted at rest. Server key from systemd `LoadCredentialEncrypted=` where available, else `LoadCredential=`, else `/etc/provenum/master.key` (root:provenum 0640, never inside the data directory, backed up separately). Admin password and token go to a new 0600 file, printed only on a terminal
- [x] Hosts: `provenum hosts add/list/remove`, `provenum hosts import --ansible inventory` for YAML and INI inventories (INI incl. host ranges like `web[01:20]` and `:children`; groups → labels; no dynamic inventories or vault) *Also `hosts show` and `confirm-key`; import keeps confirmed keys and uses `--user` (default `provenum`) rather than `ansible_user` unless `--ansible-user` is given (`docs/hosts.md`)*
- [x] Host keys: `hosts add` shows the fingerprint and stores it only with `--fingerprint SHA256:…`, `--known-hosts <file>` or interactive confirmation; `hosts import` accepts `--known-hosts`, hosts without a confirmed key are `pending_host_key` and not scanned; a changed key sets `host_key_mismatch` and the host is not scanned again until the new key is confirmed *Key scan per type (Ed25519, ECDSA, RSA-SHA2); known_hosts checked by the CLI with OpenSSH rules; mismatch is audited with both fingerprints*
- [x] SSH provider: strict host key verification, worker pool, timeouts, jittered schedule, `provenum scan [host…]` *Pinned key and key type, 15 s connect / 5 min run / 64 MiB limits, `scan_workers` (32), per-host offset within `scan_interval` (15 min); latest raw snapshot (gzip) kept for the life of the host, also after ingest; scan history kept for `scan_history` (7 days, latest run always); integration test against OpenSSH with forced command and sudoers: no other command, no PTY, no forwarding, no arguments*
- [x] SSH temporary mode (copy `provenum-collect` per arch — server ships amd64 and arm64 collectors of its own version under `/usr/lib/provenum/collectors/` with `SHA256SUMS`, other arches fail with a reason — checksum verified on the target, private dir handling `noexec`, run, delete) and SSH installed mode (forced command `restrict,command="sudo /usr/bin/provenum-collect"`) *Integration tests against OpenSSH in containers: installed mode with forced command and sudoers; temporary mode with `/tmp` mounted noexec, nothing left afterwards*
- [x] Upload provider: `POST /api/v1/snapshots` with host-bound `ingest` token *`hosts add --mode upload`, `hosts ingest-token` (replaces the previous token; `--as-header` for `curl -H @FILE`, keeping the token out of process arguments), plain or gzip up to 64 MiB uncompressed, uploads recorded as runs, a resent snapshot is recognised (duplicate) and changes nothing; archiving a host revokes its token; a busy server refuses with `503` and `Retry-After` instead of closing the connection*
- [x] Ingest: upsert assets/workloads/components, diff only `ok` sections, journal, coverage + stale detection; unreachable host → collectors `failed` *ADR 0007: per-section hashes (unchanged sections are not diffed), baseline entry on the first run instead of one entry per package, containers keyed by runtime + ID, container packages only from the container's own ok inventory; `provenum journal`, `hosts packages/workloads`, coverage in `hosts list/show`; journal retention 400 days. Amended 2026-12-04: snapshots ordered by the server's receipt time, the host clock checked for plausibility only (`clock_skew` in coverage beyond `clock_skew_tolerance`, 5 min), duplicates recognised by hash; `hosts remove` archives (no collection, journal kept), `hosts purge` deletes for good with an audit entry*
- [x] Packaging: `.deb` via nfpm, amd64 and arm64: `provenum` (server, systemd unit, `server.yaml` conffile, cross-built collectors under `/usr/lib/provenum/collectors/`) and `provenum-collect` (`/usr/bin/provenum-collect` only, no service, no user); Ansible role `provenum_target`: user, package, key line `restrict,command="sudo /usr/bin/provenum-collect"`, sudoers `provenum ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""` (no arguments, checked with `visudo -cf`); install docs *`make debs` (nfpm v2.49, pinned in `bin/tools`, reproducible file times); hardened unit (`systemd-analyze security` 1.4); upgrade restarts, purge keeps data, key and user; role needs only `ansible-core` and also sets up upload hosts (timer); `docs/install.md`. Tested in containers: role applied twice (idempotent), then SSH collection and the key restrictions; server package under systemd. The systemd credential modes of the master key are checked on the VM (in the container the service user cannot read `/run/credentials`)*
- [x] `tools/loadgen`: N simulated hosts posting snapshots via upload (incl. container package sets and random collector failures); small SSH scale test with containers running sshd *Seeded fleet (600–1,400 packages, Poisson containers from shared image profiles, drift, recreated containers), fixed offsets per host, latency percentiles and server RSS/HWM; `TestSSHScale` (`PROVENUM_SSH_SCALE`, default 6) scans sshd containers with the real scan service and ingest; first numbers in `docs/benchmarks.md` (development machine)*
- [x] `tools/testvm/hetzner`: private network; server VM (cpx32) and three targets — Debian 12, Debian 13, Ubuntu 24.04 — one of them arm64 (cax11, moved to M4: ADR 0008), at least one with Docker and running containers; target SSH reachable only from the private network and the operator's address *2026-12-05: the server is the jump host (SSH open to all, keys only; sshd hardened by cloud-init on every VM), the targets have no public SSH and are reached through it (`terraform output ssh`/`ansible_inventory` with ProxyCommand); the operator's address is optional. Also 2026-12-05: switched to Regular Performance (cpx32, cpx22) in `hel1`, because Cost-Optimized (cx, cax) had no capacity in any location; type and location stay overridable per VM in `terraform.tfvars`. **arm64:** Hetzner has no ARM capacity at the moment, so all three targets are x86; the run on real arm64 hardware is a v0.1 release criterion (ADR 0008)*
- [x] `tools/testvm/hetzner/.terraform.lock.hcl` committed (provider versions pinned)

**Acceptance:** 3 real hosts (one arm64 — moved to the v0.1 release, ADR 0008: Hetzner had no ARM capacity; at least one with Docker and running containers) scanned via SSH installed mode without any service on them; a host from an Ansible inventory import is scanned successfully; the pinned key cannot open a shell and cannot pass arguments to `provenum-collect` (tested); one host scanned in SSH temporary mode with `/tmp` mounted `noexec`, and nothing of Provenum remains on it afterwards; journal shows a package upgrade after the next `provenum scan`; stopping Docker on a host marks container coverage failed/stale and journals **no** container removals; loadgen with 1,000 hosts for 1 hour — record server RSS and latency in `docs/benchmarks.md`. Peak memory (RSS) of `provenum-collect` measured on the test VM with 50 and 120 containers from outside the process (`/usr/bin/time -v`, as printed by `scripts/bench-containers.sh`) and recorded in `docs/benchmarks.md` together with a limit for future runs; the limit refers to this external measurement. If it exceeds `runtime.max_rss_kb` by more than 10 %, the JSON is streamed instead of encoded at once.

*Acceptance run 2026-12-05 (`tools/testvm/hetzner/ACCEPTANCE.md`; server `cpx32`, targets `cpx22`, `hel1`). Met with the server, Debian 12 (Docker, running containers) and Debian 13:*
- *installed mode via the Ansible role (idempotent, no service, sudo refuses arguments), inventory import and scans;*
- *temporary mode with `/tmp` noexec, leaving nothing behind, with the noexec reason reported for `ssh_temp_dir: /tmp`;*
- *package journal; Docker stopped → failed/stale and no removals;*
- *clock skew, archive/restore/purge, the upload host (no token in `ps`, duplicate recognised);*
- *loadgen 1,000 hosts for 1 h (RSS peak 42 MiB, p99 207 ms);*
- *collector RSS with 50/120 containers, 64 MiB limit; the JSON is streamed since bf52cf6 (above 10 % with `--pretty` before).*

*Ubuntu 24.04 on 2026-12-06: all four VMs recreated from `3d27173` (packages of that commit), cloud-init
`done` without errors on each. Met with Ubuntu 24.04 (Docker, running containers), Debian 12 and Debian 13:*
- *installed mode via the Ansible role on all three (idempotent, no service, sudo refuses arguments), inventory import, scans `ok`;*
- *Ubuntu in the OS column, 571 packages = `dpkg-query -W`, containers with their packages;*
- *temporary mode on Ubuntu with `/tmp` noexec (a tmpfs), leaving nothing behind, with the noexec reason reported for `ssh_temp_dir: /tmp`.*

*M2 is complete. arm64 on real hardware moved to the v0.1 release (ADR 0008). Numbers in `docs/benchmarks.md`.*

---

## M3 — Feeds, matching, actions (hosts and containers)

Decisions taken before starting (2026-12-06): [ADR 0009](adr/0009-advisory-sources.md) (sources,
supported releases, data licences), [ADR 0010](adr/0010-finding-states-priority-kernel.md)
(finding states, `unconfirmed`, priority basis, kernel), [ADR 0011](adr/0011-feed-data-is-untrusted.md)
(feed data is untrusted). Debian first, completely, and checked against the snapshot host (M3a);
then the web UI (M4), and Ubuntu after that (M3b): [ADR 0012](adr/0012-web-ui-before-ubuntu.md).

### M3a — Debian

- [x] Feed framework (ADR 0011): schedule, conditional fetch, size limits, staging + atomic swap (a bad fetch never replaces the last good data), plausibility checks, status per feed (`last_attempt`, `last_success`, `last_error`, counts, staleness), User-Agent `provenum/<version> (+https://github.com/ropslabs/provenum)` with optional `feeds.contact` (no e-mail address by default), offline export/import (without Debian tracker data until its licence is clarified), `provenum feeds` *2026-12-07: offline bundles are plain tar files with a manifest (SHA-256, size, source date, last check); the import verifies the whole bundle first, then imports each feed like a download and also rejects older data; freshness starts at the exporting server's last check; the Debian tracker is left out and refused (ADR 0011)*
- [x] Debian Security Tracker JSON import (ADR 0009): per release status, fixed version, urgency, no-dsa reason; `TEMP-…` IDs as advisory IDs of their own (ADR 0010); synthetic fixtures in `testdata/feeds/` (no licence stated for the tracker data; asked, see M4); fuzz target; credited as the Debian Security Tracker in `provenum feeds` and `docs/feeds.md` *2026-12-07: feed `debian-tracker`, checked against the live export. Only the releases with security support are imported (a `<codename>-security` suite in the data, or `feeds.sources.debian-tracker.releases`): bookworm and trixie, 151,175 rows, 0 dropped, about 6 s, 17 MB in SQLite. Only the current generation is kept; a test shows the database does not grow over repeated imports*
- [x] `debian-security-support` import (limited and ended support per release); synthetic fixtures
  - Import done 2026-12-08 (feed `debian-security-support`, `internal/server/feeds/securitysupport`): the repository archive from salsa (all release files, 162 entries, checked live), patterns and the first-match rule, `non-supported` without date or version kept as ended; synthetic fixtures, fuzz target.
  - Shown since 2026-12-09 (ADR 0010): ended → a summary section and the reason on the evidence, off the watchlist; ending within 90 days → a summary line; limited → host detail and evidence only; no action kind of its own in M3a. A new list rematches every host.
- [x] CISA KEV, FIRST EPSS import (real excerpts; EPSS credited to FIRST); fuzz targets
  - Done 2026-12-07: KEV since the feed framework. EPSS: feed `epss` (`internal/server/feeds/epss`), the daily CSV checked live (`epss.empiricalsecurity.com/epss_scores-current.csv.gz`, as on FIRST's "Get the Data" page; model v2026.06.15, 420,485 rows, 0 dropped, about 2 s); model version and score date from the comment line kept as `data_version`/`data_date` in the feed state (migration 0015); real excerpt in `testdata/feeds/epss/`; fuzz target; credited to FIRST in `provenum feeds` and `docs/feeds.md`
- [x] endoflife.date import (distribution support dates; LTS counts as supported, ELTS only with its sources configured; upstream products) + `eol_map.yaml`. **Required, with a test for each case (decided 2026-12-07):** a planned end of security support must not block the Debian tracker for all releases. When a release leaves the tracker data and its support end (LTS included) per fresh endoflife.date data has been reached, the import is accepted automatically, without `--force`, and its hosts go to `os-migration`. An unexpected disappearance stays rejected: support end not reached, or no fresh EOL data for the release
  - Done 2026-12-07 (`internal/server/feeds/eol`, feed `endoflife`): API v1 `/api/v1/products/full` checked live (schema 1.2.1, 490 products, 9,506 release cycles, 0 dropped); every product is kept for the upstream checks later; real excerpt with the MIT notice in `testdata/feeds/endoflife/`; fuzz target; credited in `provenum feeds` and `docs/feeds.md`. `eol_map.yaml` maps Debian and Ubuntu (support end: `eolFrom`; for Debian the end of LTS) and the tracker's codenames; the import is rejected when a mapped product is missing. Tests: `TestTrackerReleaseEnded`, `TestEOLSync`, parser tests. **Changed the same day (decided 2026-12-07):** a release never blocks the others; a missing release is kept frozen instead of rejecting the import (see the EOL logic item)
- [x] Scheduled CI job: every parser against the live feeds, nothing stored
  - Done 2026-12-08: workflow "Live feeds" (`.github/workflows/live-feeds.yml`, daily and by hand) runs `make live-feeds`: `TestLiveFeeds` (build tag `livefeeds`) syncs every default feed from its real source with the server's limits and checks into a throwaway database and fails on a feed not `ok`, fewer records than a minimum far below today's, or more than 1 % dropped; nothing is stored or uploaded. A new feed without a minimum fails the test. First local run: kev 1,815, debian-tracker 151,496 (bookworm, trixie), endoflife 9,513, epss 421,025 records, none dropped
- [x] Matcher: source-package based, Debian version comparison, finding states (`affected`, `fix_published`, `fix_available`, `remediated`, `advisory_removed`); `fix_available` only when the `aptsources` candidate is ≥ the fix, otherwise `fix_published` with its reason (ADR 0010); `remediated` only when the host has the fixed version installed; an advisory that leaves the feed (TEMP → CVE, withdrawn, renamed) closes its finding as `advisory_removed`, never `remediated`; a rejected import closes nothing; a release that leaves the feed (also by `--force`) closes nothing and gives its hosts the gap "no advisory data" or `os-migration`; a test for each (ADR 0010); golden-file tests
  - Done 2026-12-07 (`internal/server/match`): findings per host, source package and advisory in `findings`, every state change in `finding_events`, what each match was based on and its gaps in `match_state`. Recomputed after every recorded scan or upload, after a host is restored, after every accepted import of the Debian tracker, and once at start; archived hosts are not matched. Golden file `testdata/match/debian-12.golden.json` (Debian 12 fixture, synthetic tracker rows). Also closed, never as fixed: `package_removed` (no binary of the source installed any more) and "now listed as not affected" (`advisory_removed`), ADR 0010. Closing because of the host needs a successful dpkg run. Not yet: containers (the kernel followed as its own item), a CLI to list findings (comes with `provenum actions`)
- [x] `unconfirmed` flag with reason: no actions, counted on the summary (ADR 0010)
  - The flag and its reason are stored with each finding since the matcher (2026-12-07); "no actions" and the summary count come with actions
  - Done 2026-12-08: counted on the summary by cause (`match.UnconfirmedCause`, prefixes shared with the code writing the reasons) with the KEV count; `provenum actions --unconfirmed` and `GET /api/v1/unconfirmed` list them for review, grouped by source package and cause, the running kernel per host
  - Added 2026-12-08 (ADR 0010, "KEV and `unimportant`", after CVE-2026-123158 in OpenSSH): in CISA KEV, Debian urgency `unimportant` and no fix → `unconfirmed` ("KEV listed, Debian rates unimportant (likely not the affected configuration)", with the tracker link), not on the KEV list; with a fix a P1 `package-upgrade` (or a P1 `apt-sources` action when the fix is not installable) whose reasons name both assessments. Tests: `TestRate`, `TestBuildKEVUnimportant`, `TestUnconfirmedReason`, `TestSummarise`, API and CLI with the seed fleet (`actiontest.LibxmlKEVMinor`)
- [x] Source package → installed binary packages mapping for actions
  - Done 2026-12-08: each target of a `package-upgrade` has `packages[]` (binary package, architecture, installed version, apt candidate): the installed binaries of the source that lack a fix the action closes, once across advisories, every architecture; binaries whose candidate is what is installed are left out. Kernel: the matcher names the package whose candidate brings the fix (the meta package `linux-image-amd64`), since a fix comes as a new image package; the running image is not upgraded. `show` prints them, `--json`/API as `packages`. Stored with the targets (JSON, no migration); the next recompute fills existing actions. Tests: `TestBuildPackages`, `TestKernelUpgradePackage`, store round trip, API detail
- [x] Source version and epoch (rule corrected 2026-12-07, ADR 0010): the `Source:` version is compared exactly as dpkg recorded it. When `Source:` names no version (`zlib1g`, source `zlib`), the source version is the binary version, epoch included; the tracker names zlib's fixes with the epoch. An epoch that only the binary package carries (`bsdutils 1:2.38.1-5+deb12u3` of source `util-linux 2.38.1-5+deb12u3`, likewise libbpf) is not added: those source packages have no epoch, nor do the tracker's fixed versions. It matters only when an apt candidate (a binary version) is turned into a source version: the candidate must carry the same epoch, which is dropped. The earlier plan (reconstruct the epoch from the binary, else `unconfirmed`) was dropped, as it would have hidden every util-linux advisory. Tests: `TestSourceVersionIsUsedAsIs` (both directions), `TestCandidateSource`, `TestDpkgSourceEpochFixture`, golden file
- [x] Kernel (ADR 0010): binary → source mapping (`linux-image-*`, `linux-signed-*` → `linux`) with its own tests; compare the running kernel; `host-reboot` when the fix is installed but not running; unfixed kernel CVEs as one counted watchlist line per host
  - Done 2026-12-07 (`internal/server/match/kernel.go`): `linux-signed-<arch>` → `linux`, `linux-signed-<series>-<arch>` → `linux-<series>` (bookworm's `linux-6.12`), verified against the bookworm-security indices. The running kernel is compared by its build (`uname -v`, new snapshot field `kernel.build`), because image names do not change with every upload. A fixed image installed but not running gives `fix_available` with "reboot needed" (the basis for `host-reboot`). Without the build, or with a kernel not from a package, no kernel finding closes. Only the running kernel's source is matched; other installed kernel series, WSL and custom kernels are gaps. A series change proven by the build closes the old series' findings as `package_removed` ("running kernel moved to …"). The matcher uses a package inventory only for the release it was taken on (`no_inventory` otherwise; `assets.inventory_os`). Tests: `TestKernelOutcomes`, `TestKernelReboot`, `TestKernelSeriesChange`, `TestInventoryMustMatchRelease`, golden file. Still to do with actions: the `host-reboot` action itself and the counted watchlist line for unfixed kernel CVEs (listed under action kinds)
- [x] EOL logic: distribution support vs. distro-packaged vs. upstream software (ARCHITECTURE §5.3); releases without advisory data shown as a coverage gap, with `os-migration`; the hosts of a release that left the tracker after its support end go to `os-migration`, with a test; a Debian release with Freexian ELTS sources configured gets the gap "ELTS active, no advisory data" and no `os-migration` (ADR 0009). **A release never blocks the others (decided 2026-12-07, ADR 0011):** a release missing from the tracker import does not reject it; its last good data stays frozen, marked out of date ("release missing from tracker since …"), and closes no findings; its hosts go to `os-migration` once its support end per EOL data is reached, without `--force`
  - Done 2026-12-07. Feeds: a missing release's rows are copied into each new generation (`CarryFeedReleases`), with `missing_since` and a record count per release in `feed_state.release_state` (migration 0012, filled for existing imports); the shrink rule compares each current release with its own count; the first import without a release is audited as `feed.release-missing` with what endoflife.date says; `provenum feeds` shows frozen releases. Matcher: frozen releases are matched, gap "advisory data for … is out of date"; an advisory missing from frozen data closes nothing, but `remediated` and `package_removed` depend only on the host and still close (corrected 2026-12-07). Frozen data is kept while an active host runs the release and dropped after 30 days without one (`feed.release-dropped`); a changed release selection is applied to the kept download at server start (`feed_state.selected`, migration 0014). Tests also: `TestFrozenReleaseRetention`, `TestFrozenReleaseWithoutHosts`, `TestReselectAtStart`, `TestReleaseInUse`. every host gets a support status (`supported`, `ending` within 90 days, `ended`, `extended` for ELTS, `unknown` with its reason) in `match_state.os_support` (migration 0013), from endoflife.date data within its staleness limit; Debian ends with LTS; ELTS recognised by `Origin: Freexian` / `Label: Freexian-Extended-LTS` (checked against Freexian's Release files); Ubuntu in ESM is `unknown` until M3b; hosts are recomputed after endoflife imports and daily after midnight UTC. Distro-packaged software never gets upstream EOL (`TestNoUpstreamEOLForDistroPackages`). Tests: `TestTrackerReleaseEnded`, `TestPlausibleShrinkPerRelease`, `TestCarryFeedReleases`, `TestFeedReleaseStateBackfill`, `TestFrozenRelease`, `TestFrozenReleaseEnded`, `TestSupportWithoutAdvisoryData`, `TestOSSupport` (20 cases). The `os-migration` action itself and showing the status come with the actions items; upstream EOL for images with the image items (Later)
- [ ] Incremental recompute on snapshot change and feed delta; stale data never auto-resolves findings
  - Since the matcher (2026-12-07): a host is recomputed after each scan or upload, and every host after each accepted tracker import; a failed dpkg run never closes a finding. Still to do: recompute only the hosts with sources in a feed delta, measured at loadgen scale. Moved with ADR 0013 step 2b after M4 (2026-12-10): a full rematch of 1,000 hosts takes 37.5 s since step 2a, well within the 5-minute target
- [x] Restart before `remediated` (decided 2026-12-07, ADR 0010): a finding whose fix is installed while a running process still maps deleted files of the source's packages stays `fix_available` with "restart needed: <units/processes>" (finding field `restart`; kernel: `reboot`); procmaps failed or not collected: `remediated` with "restart state unknown"; container processes do not count for host findings; a fix installed before the first scan opens nothing
- [x] Collector `privileged` (first named `setuid`): the host's package files that start with raised privileges (`privileged_files[]`): the setuid or setgid bit, or file capabilities (`security.capability`, e.g. `cap_net_raw`, `cap_setuid`; added 2026-12-07). "Not in use" never downgrades a finding of such a program (decided 2026-12-07: their flaws are exploited by starting them, and `procmaps` only sees what runs at scan time). Only dpkg-registered files outside data trees, checked with `lstat` and `lgetxattr`; a file whose mode cannot be checked fails the collector, one whose capabilities cannot be read is listed as privileged with the reason
- [x] Host actions: `package-upgrade` (one per ecosystem and source, "closes N of M CVEs"), `service-restart`, `host-reboot`, `os-migration`; stored with an ID derived from the grouping key (never the set of hosts), reopened with the same ID; priority P0–P3 with `reasons[]` that always name the basis (ADR 0010); KEV always P0 (P1 when Debian rates it `unimportant`, decided 2026-12-08); "not in use" lowers only non-KEV findings, by one level (P1 → P2, P2 → P3), never privileged programs (setuid, setgid, capabilities) or unknown use; use orders actions within a priority; restarts and reboots take the priority of the findings waiting for them, P3 without one; Debian `unimportant` capped at P3 unless in KEV; a kernel finding whose fix is installed but not running leads to `host-reboot`, never to `package-upgrade`; missing or stale KEV/EPSS data named in the reasons
- [x] Action kind `apt-sources` (decided 2026-12-08, ADR 0010): one per host and cause that keeps a published fix from being installable, variant `refresh` (apt lists older than `apt_lists_max_age`) or `add-security` (no security repository); priority of the host's highest `fix_published` finding; none without such a finding
  - Corrected 2026-12-08 after a live run (demo containers have the security suite configured, their images remove the lists): collector `aptsources` reports the configured sources (`apt_sources[]`: suites only, never URIs); a configured suite without a list, or no lists at all, is `refresh`; `add-security` only when the suite is not configured; sources unknown: the reason names both. A list the collector cannot read (lz4, as in Docker's Debian images) counts as present, the candidate as unknown ("apt candidate unknown: …"), with a coverage gap
  - [x] lz4-compressed apt lists (Docker's Debian images) are read (decided 2026-12-08): own decoder `internal/collect/lz4`, standard library only, decompressed size capped like every list; fuzz-tested against `github.com/pierrec/lz4/v4`, which is used only in `_test.go` and not linked into either binary. xz, zstd, bzip2 and lzma stay "could not be read"
- [x] Summary and watchlist (with the CLI): KEV-without-fix surfaced on summary; unfixed kernel CVEs as one counted watchlist line per host and kernel (ADR 0010); `unimportant` without a fix on the watchlist only
  - Done 2026-12-08 (`provenum actions --summary`, `--watchlist`; `GET /api/v1/summary`, `/api/v1/watchlist`; docs/actions.md): one sentence and the open actions by priority; known exploited vulnerabilities no action fixes, with CISA's `requiredAction` and `notes` (kept by the KEV import since migration 0019, also in `--raw`); published fixes not installable without a host-wide cause, counted by cause; coverage gaps per host (scan failed, asset stale, collectors failed or stale, match gaps); OS support ending within 90 days; feed freshness; watchlist count. The summary reads all open findings; its response time at loadgen scale is measured with the incremental recompute
- [x] CLI: `provenum actions [--summary] [show <id>] [--raw]`, `provenum feeds`
  - Done 2026-12-08: `provenum actions` (filters `--priority`, `--kind`, `--host`, `--closed`/`--all`), `show <id>` (level 2: every host with its priority, the change and what uses the packages) and `--raw` (level 3: evidence per finding with the data sources credited), all with `--json`; API `GET /api/v1/actions` and `GET /api/v1/actions/{id}[?evidence=true]`. `provenum feeds` since the feed framework. `--summary` and `--watchlist` since 2026-12-08 (item above)
- [ ] Shared assessments per package version and a precomputed summary ([ADR 0013](adr/0013-shared-assessments.md), decided 2026-12-10), in four steps, each measured with loadgen before the next: assessments and asset sources with the join; history; incremental rematch (completes the item above); stored overview and SQL aggregation. Targets at 1,000 hosts with real package lists: summary and queue p95 < 200 ms, server RSS < 500 MB, full rematch < 5 min
  - Step 1 done 2026-12-10: shared assessments in the matcher (tracker rows and the rows open at a version, once per tracker generation); full rematch of 200 hosts 24.1 → 6.2 s, findings identical (`docs/benchmarks.md`). The join moves to step 2, with the history and findings kept open for a restart (ADR 0013 amendment, decided 2026-12-10)
  - Step 2 in two parts (ADR 0013 amendment): **2a** actions and overview read findings per group and host, one at a time, and never hold them all; the overview is stored (`overview_at`); the matcher reports changed groups and the action service recomputes only those, at most every 5 s; upload spread (`RandomizedDelaySec=` with `FixedRandomDelay=`, `loadgen -once -spread`); `GOMEMLIMIT=400MiB` in `provenum.service`. **2b** asset sources, the join, the history, finding keys, rows kept for a restart (oldest loaded version)
  - Step 2a done 2026-12-10 (development machine, `docs/benchmarks.md`): 1,000 hosts at 246 MB peak memory (before up to 2.5 GB), summary p95 72 ms, action queue p95 92 ms, full rematch 37.5 s; all at once every upload stored (258 refused once and retried, `Retry-After` from the measured admission rate), spread over 15 min none refused. On the server VM: acceptance item M "Load (ADR 0013)" *Met 2026-12-13 on the reference VM: peak memory 232 MiB, summary p95 39 ms, queue p95 45 ms, full rematch 19 s (`docs/benchmarks.md`)*
  - All targets are met with 2a; step 2b is an internal rebuild the next visible steps do not need. It moved after M4 (decided 2026-12-10; section "ADR 0013 step 2b" below), and steps 3 and 4 with it
- [x] Actions and counts first ([ADR 0014](adr/0014-actions-and-counts-before-cves.md), decided 2026-12-10): levels 0 and 1 name no single advisory. Summary: KEV without a fix as a count per package with its hosts; no advisory lists in the summary JSON. Queue: "closes 1 CVE" instead of the ID. Watchlist: counts per package, the IDs with `--raw` *Done 2026-12-10 for API, CLI and web UI, also the reasons (counted per basis) and the level 2 details of restarts and apt-sources (ADR 0014, implementation); the CISA texts per CVE moved to the raw watchlist*
- [x] Debian checked against the snapshot host (acceptance below), on the VMs after the first visible web UI stage (M4 step 1), together with a first look at the UI with real hosts ([ADR 0012](adr/0012-web-ui-before-ubuntu.md), amendment of 2026-12-10) *Done 2026-12-13: acceptance met (below; run in `tools/testvm/hetzner/ACCEPTANCE.md`, numbers in [benchmarks.md](benchmarks.md#m3a-acceptance-1000-hosts-with-real-package-lists-reference-test-vm)); M3a ticked off by the user on 2026-12-13. Still open before v0.1 and kept as items of their own: "Fix package sources" (M4), and under v0.1 the KEV fallback source, the feed import without a data date, the scan schedule after standby and the wall clock stepping backwards*

Moved to M3b on 2026-12-08 ([ADR 0012](adr/0012-web-ui-before-ubuntu.md), amendment), still
required for v0.1: container package matching and the container action kinds, and "restart
needed" for upgrades before the first scan.

**Acceptance (M3a, ADR 0012):** on a Debian 12 test host whose apt sources point to snapshot.debian.org at a fixed date about six months back, a list of known vulnerable source packages, prepared beforehand from the tracker and independent of Provenum's matcher (at least 20, including the kernel and one backport case), is found completely. The kernel build (`uname -v`) is checked on the snapshot host (`tools/testvm/hetzner/ACCEPTANCE.md`, step K). No EOL action is created for distro-packaged software whose distro release is still supported. Summary and queue respond < 200 ms (p95) at loadgen scale with real package lists, with server RSS < 500 MB and a full rematch < 5 min (ADR 0013), measured on the server VM. **Hand-checked sample (Debian part):** about 25 Debian host findings (no container findings, ADR 0012 amendment) are verified against the Debian Security Tracker with 0 false positives caused by backports; the user re-checks about 10 of them. VMs: the server and the Debian 12 snapshot host.

*Acceptance run 2026-12-13 (`tools/testvm/hetzner/ACCEPTANCE.md`, server `cpx32` and snapshot host `cpx22` in `hel1`, snapshot 2026-06-01, commit f36e3d6; numbers in `docs/benchmarks.md`). Met. Three of the sample findings were re-checked by the user (brotli, a KEV case; openssh, KEV but Debian `unimportant`; curl, the backport case), the other 22 were checked against the tracker by Claude, which the user accepted; M3a ticked off on 2026-12-13:*
- *Snapshot host as described after recreating it with the cloud-init fix of PR #81 (the first one failed step 0: cloud-init's packages module refused the downgrade the snapshot pin needs). Kernel 6.1.174-1 of 2026-05-26 running; `uname -v` equals the collected build and names the package version (step K)*
- *Recall: 35 of 35 expected source packages (kernel included) and 5,513 of 5,513 CVEs have an open finding; the backport case curl CVE-2023-46218 has none*
- *No EOL action, no single advisory at levels 0 and 1 (`--summary`, the queue and their `--json`)*
- *8,019 open findings → 1 action (P0: refresh package lists, the lists are the snapshot's): the queue asks for what makes the fixes installable instead of 39 upgrades apt cannot offer*
- *Sample: 25 findings checked against the tracker's JSON with `dpkg --compare-versions`, 0 false positives*
- *Load: both runs met every ADR 0013 target (above)*
- *Seen on the way: the KEV download from the VM is refused by cisa.gov (HTTP 403; fine from the development machine); the KEV data came by offline bundle. Items under v0.1*

---

## M4 — Minimal web UI (Debian first, ADR 0012)

Started on 2026-12-10, before the M3a acceptance on the VMs ([ADR 0012](adr/0012-web-ui-before-ubuntu.md),
amendment). The first visible stage comes first; everything else follows it.

Since 2026-12-13 ([ADR 0015](adr/0015-inventory-first.md), accepted): inventory first, alerts only
for important vulnerabilities, "where does it run?" search. Order: step 1, the items "after step 1"
already done, then **step 2**, then the remaining M4 items (the router before step 2.3). Within
step 2, the `where` search (2.4) comes before the assets view (2.3) (decided 2026-12-14).

The question for every change (decided 2026-12-14, ADR 0015): **does it help to know what runs
where, or to act quickly on an important vulnerability?** If not, it goes here for later.

**Step 1 (first visible stage):**

- [x] React app per ADR 0003 in `web/`, embedded in `provenum`; the server still starts without it and says so *2026-12-10: Vite, React, TypeScript, Tailwind, TanStack Query and nothing else; `make web` builds only when its inputs changed and is skipped with a note without npm; CI builds it with Node 22 and runs `npm audit --omit=dev`; files outside `/api/` are public (they hold no data), with a strict CSP and hashed assets cached for a year*
- [x] Login with a password and a session cookie (HttpOnly, SameSite=Strict), CSRF protection for the UI API, logout *2026-12-10: `POST`/`DELETE /api/v1/session`, 12 h sessions (migration 0022, only the SHA-256 stored), CSRF header `X-Provenum-Request`, sessions read only (scope `read`), at most 2 password checks at once (`docs/server.md`)*
- [x] Level 0 summary (incl. coverage gaps and feed freshness) + level 1 action queue, against the existing API *2026-12-10: layout and style after the user's design: dark header with navigation, the headline "N urgent actions today, M hosts affected" (P0 actions and their hosts; without P0 what comes next; changed 2026-12-15 to "N urgent alerts today", as container alerts count in it and are not actions) over the server's sentence, known exploited vulnerabilities without a fix above the counts, five counts (P0, P1, P2–P3, watchlist, unconfirmed), the action queue on the left with the selected action's level 2 below it, on the right what else needs attention, coverage gaps, the watchlist as counts and feed freshness with the data sources credited. Inter for text and Space Grotesk for headings, self-hosted (`@fontsource-variable`, OFL-1.1, licence texts served under `/licenses/`). Counts only at levels 0 and 1 (ADR 0014)*
- [x] `make demo` serves the UI: open it in a browser, log in, see the demo hosts' summary and actions *2026-12-10: the demo names the URL and where the password is, without printing it; `npm run dev` for hot reload against the demo*
- [x] A realistic demo *2026-12-11: the Debian targets are at the state of 2026-08-24 (base image and `curl`, `nginx`, `php-cli` from snapshot.debian.org), with current package lists, nginx running and the collector as root with `SYS_PTRACE` (no permanent procmaps gaps): 34 package upgrades, 5 of them P0 for known exploited vulnerabilities (brotli, php). No kernel case: containers run the machine's kernel (the M3a snapshot host has one)*

**Step 2: inventory and alerts ([ADR 0015](adr/0015-inventory-first.md), decided 2026-12-13):**

- [x] 2.1 Alert classes and routine updates (server, summary and queue API, CLI, home screen): KEV P0; the operator's watchlist P1; EPSS ≥ 0.5 on packages in use, privileged or of unknown use P1 (`alerts.epss_min`); OS support ended P1; Debian urgency `high` only a reason. Everything else one routine line for the fleet and one per host, no advisory counts at levels 0 and 1. The old watchlist becomes "No fix yet" (`--no-fix`, `/api/v1/no-fix`) and leaves the home screen *Done 2026-12-13 (docs/actions.md): the alerts are the P0 and P1 actions (`GET /api/v1/actions` by default, the rest with `priority=P2,P3` or `all`); stale EPSS data raises nothing. Pending updates are counted by the matcher per host (every installed package with a newer apt candidate), with what uses them and a kernel upgrade; `GET /api/v1/routine` and `provenum actions` give one line per host, the summary one for the fleet; hosts with unknown candidates are counted apart. `/api/v1/watchlist` and `--watchlist` answer for one more release with a deprecation note. On the demo: 34 actions → 5 alerts (P0) and 2 hosts with routine updates; 35 and 41 pending packages, equal to `apt list --upgradable` in the containers. The watched class comes with 2.2; the level 2 of a host's routine updates (packages with installed and candidate version, which bring security fixes) with the host detail in 2.3*
- [x] 2.2 Operator watchlist: `provenum watchlist add|list|remove` (CVE, `--package`, `--image`), API (scope `plan` to change, audited), a "watch" button in the UI *Done 2026-12-13 (docs/actions.md#watchlist): migration 0025; `GET`/`POST /api/v1/watchlist/entries`, `DELETE /api/v1/watchlist/entries/{id}` (`/api/v1/watchlist` stays "No fix yet" for one more release). A watched CVE or package (source or binary name, `*` and `?` as wildcards) with an open finding is at least P1 on every host, never lowered by use; KEV stays P0. Each entry says where its findings stand (action, no fix yet, not installable, unconfirmed; unmatched hosts unknown); entries with findings no action fixes are on the summary. Web UI: a Watchlist card on the overview and a "Watch" button on a package upgrade; sessions carry `plan` besides `read`. Image entries are stored and match nothing until 2.5* *Changed 2026-12-14 (decided by the user, migration 0026): a package entry is a source package with all its binary packages, so one entry holds across releases (libssl3/libssl3t64); a binary name is turned into its source with a note ("libssl3 → watching source openssl"), a name built from several sources is refused; `--binary` (kind `binary`) watches one binary package only; the "Watch" button watches the source. Entries that named only a binary package became binary entries*
- [ ] 2.3 Assets view: hosts (OS release, support status and end, kernel, last scan, coverage, pending updates), containers and images (where, base OS and its support), services, packages; host and container detail, with the host's routine updates at level 2 (ADR 0015, section 4: each pending package with installed and candidate version, whether it brings a security fix, the restarts and reboot that follow; `match.PendingUpdates` computes the list from the latest snapshot) *Hosts done 2026-12-14 ([assets.md](assets.md)): `/assets` lists the hosts (OS support and end, kernel and reboot, last scan, coverage, pending updates, open actions, containers and services), `/assets/hosts/{name}` is one host with its gaps, open actions, pending updates at level 2 (`GET /api/v1/hosts/{name}/updates`, `provenum hosts updates`: installed and candidate version, the advisories each upgrade closes with KEV, restarts and reboot; as the matcher counts them on the demo: 35 and 41, the counts that equalled `apt list --upgradable` in 2.1), containers, services, packages and collectors; "—" where nothing was collected, never zero. Still to do: the fleet-wide containers and images view (where, base OS and its support), and pending updates in the host list for non-Debian hosts (the matcher computes them for Debian only; the host page has them)*
- [x] 2.4 `where` search: `GET /api/v1/where`, `provenum where`, search field in the UI; per host and container one explicit state (ADR 0015, section 2), never blank; `docs/where.md` *Done 2026-12-14 ([where.md](where.md)): package (binary, source, or the name followed by a version: `php` finds php8.2), unit, process, image (reference, tag pattern, digest) and CVE; packages grouped per host or container and source, with version (compared with a searched version), use (procmaps, recorded by the matcher in `package_users`, migration 0027) and the source's open advisories. A CVE gets per host and container one of the ADR's states, "fixed" saying "Debian backport to bookworm" for a `+debNuM`/`~debNuM` fix; hosts without Debian data, never scanned or with an outdated package list are named as unknown, never counted as not installed; the limits are part of every answer. UI: search field in the header, the result under `/?where=…` until the router. Demo: `where CVE-2023-44487` gives nginx "affected, fix installable" on bookworm, "fixed" on trixie, nghttp2 "fixed (Debian backport to bookworm)", the Ubuntu host unknown; 11 ms. Not yet measured: p95 at 1,000 hosts (step 2 acceptance, on the reference VM). Still to come in 2.5: "not from Debian" and container findings; in 2.6 image metadata versions. Added 2026-12-14: a CVE search answers "do I have to act?" in one line under the CVE ("Action needed on 2 hosts: fix installable · fixed on 1 · unknown on 1"; each host and container counted once with its most urgent state; unknown and unconfirmed always named on their own, never as no action needed), and a match's "fix installable for N" (or its state) links to the open action that does it (upgrade, package sources, restart, reboot), in the UI under `/?action=…` until the router. Changed 2026-12-14: no fix yet counts as action needed ("mitigate (no fix yet)") only when the CVE is in CISA KEV or the finding is watched; otherwise it is its own amber "no fix yet on N hosts", neither action needed nor not, so old unimportant CVEs do not turn red*
- [ ] 2.5 Container package matching for Debian-based images (moved from M3b; watched images (2.2) then get their findings), and packages not from Debian (PGDG, nginx.org, packages.sury.org, …) recognised and not assessed with Debian's data, on hosts and in containers: state "not from Debian, not assessed", an origin that cannot be told `unconfirmed`, never "fixed"; the inventory and `provenum where` show version and origin ("php8.2 8.2.x from packages.sury.org") *Packages not from Debian done for hosts 2026-12-15 ([where.md](where.md#packages-not-from-debian)): the version decides (marker of another repository, or newer than Debian's newest in the release, from the tracker's repository versions, migration 0028); the apt lists name the repository (`Origin` of the Release file) and make an origin that cannot be told `unconfirmed`; a list holding a quarter of the installed packages counts as the distribution's (a mirror with its own Origin). Debian's backports (`~bpo`) are an origin of their own, "Debian backports (no security support)", not assessed; a version newer than the tracker's newest stays Debian's when a Debian list of the host offers it. No finding for such packages, an open one closes with the repository as the reason; `provenum where` and the UI show "from nginx", a CVE "not from Debian (not assessed)", the host's package list the origin. Container package matching done 2026-12-15 ([where.md](where.md#containers)): Debian containers matched with their own release (os-release codename, migration 0029), in their own scope; a fix is "fixed in Debian: pull or rebuild the image", no action until M3b; origin by version only; a container not assessed keeps its findings, one that is gone closes them. Container alerts done 2026-12-15 ([actions.md](actions.md#container-alerts)): until the image actions of M3b, a running container with a finding in CISA KEV (P0) or on the watchlist (P1) is an alert on the summary and in the queue, "Pull or rebuild image nginx:1.27 · web-01", with a link to the search. Still to do: watched images (2.2) get their findings*
- [ ] 2.6 Versions from image metadata: allowlisted environment variables of the image (`PHP_VERSION`, `NODE_VERSION`, `JAVA_VERSION`, …, checked against the official Dockerfiles) and `org.opencontainers.image.version`, from the existing image inspection; nothing else of the environment stored or logged, nothing executed in a container; "version known, not confirmed by the distributor"

**Step 2 acceptance (ADR 0015):** KEV cases: an independently prepared list (KEV × tracker × installed sources) shown completely as P0 alerts and found by `provenum where CVE-…`, KEV entries Debian rates `unimportant` as P1 or "to check". Backport cases: at least 5 CVEs fixed by a Debian backport answered "fixed (backport)" where installed and "affected" where not; at least 3 "not affected per Debian" and 1 "unknown". Search p95 < 500 ms for package, version, image and CVE queries at 1,000 hosts with real package lists and their containers, server RSS < 500 MB, on the reference VM. Image metadata: `where php`/`where node` show official images with their declared version; no environment variable outside the allowlist in the snapshot; only list and inspect endpoints called. PGDG and nginx.org packages "not from Debian, not assessed". Routine: pending updates equal `apt list --upgradable`; no advisory counts outside alerts at levels 0 and 1 (UI, CLI, JSON).

Next decision after step 2: an inventory of the `.jar` files Java processes have open ([ADR 0016](adr/0016-java-archive-inventory.md), proposed).

**After step 1:**

- [x] Short action titles at level 1, in API, CLI and UI *2026-12-12: the title says what and where ("Upgrade openssl · 3 Debian bookworm hosts", "Refresh package lists · demo-debian13"), the new field `effect` what it achieves ("closes 3 CVEs, 1 known exploited", "23 fixes waiting"; migration 0023); `provenum actions` shows title, effect, hosts and impact, the reasons are level 2 (`show`)*
- [x] "Why this priority" (level 2) lists only what decides the priority *2026-12-12: the bases (KEV, EPSS, Debian urgency), "used by …" and "not in use … (P2 → P3)" when that lowered it; "… not lowered" and "KEV: stays P0" are evidence only (level 3). What a package upgrade leaves open is the new field `not_closed` ("10 CVEs: no fix in Debian yet", migration 0024), shown as "Not closed by this action"*
- [x] Coverage gaps at level 0 in short, plain words, the technical details in the host detail *2026-12-12: every gap has a short form and a detail (`store.Gap`; gaps stored as plain strings are still read); the summary, `provenum actions --summary` and the UI show the short forms ("Usage data incomplete, collector needs root"), `GET /api/v1/hosts/{name}` and `provenum hosts show` both*

- [ ] Login details: login rate limit, session expiry and list, password change
- [x] Router for the level 2 and 3 pages (TanStack Router or React Router, ADR 0003), with links that can be shared *Done 2026-12-14 (ADR 0003, amendment): `web/src/router.tsx` on the History API instead of a library, no new dependency; pages `/`, `/where?q=…`, `/actions/{id}`, links are `<a href>` (new tab, sharing), the way back to the page a page was opened from (only a path on this site, checked by `safePath`, tested with `node:test` in `make test`); build files moved to `/static/` so the Assets view can use `/assets/…`; `/?where=` and `/?action=` links redirected*
- [ ] Frontend checks beyond `tsc`: lint (ESLint or Biome) and component tests, in `make check` and CI
- [ ] Seen on the M3a snapshot host (2026-12-13), first look at the UI with a real host: (a) "used by" in `provenum actions show` lists every unit (22 there); cap it as the UI does ("and 18 more"). (b) An action over many packages (refresh package lists) says "in CISA KEV since 2023-10-10" without naming the package; name it at level 2. (c) moved to the item below
- [x] The routine line names the scan's own processes as restarts (seen 2026-12-13 on the demo: "then restart nginx, sshd, sudo" on demo-debian12, "sshd-session" on demo-debian13): `sudo` and the SSH session that run `provenum-collect` map libraries of packages that upgrade. Leave the collector's own process and its ancestors out of procmaps' usage (they end with the scan); `sshd` itself stays *Done 2026-12-13 (`docs/collect.md`): procmaps leaves out the collector and its ancestors started at most 10 minutes before it, never PID 1 (the start time decides: where sshd is PID 1, the session's sshd-session is a child of PID 1). On the demo afterwards: "then restart nginx, sshd" on both hosts*
- [ ] "Fix package sources" instead of "Refresh package lists" when refreshing cannot help (seen on the M3a snapshot host, 2026-12-13; to be done before v0.1, kept as an item of its own on 2026-12-13): package lists fetched today whose `Release` date is 195 days old (a frozen mirror or snapshot) still say "Refresh package lists". Name the cause with the reason (the age of the `Release` date), at level 2 the affected suites, never URIs
- [ ] Level 2 action detail: targets, what runs there, restart/downtime needed *First version 2026-12-10 below the queue, since 2026-12-12 next to it: reasons, impact, per host OS, installed and fixed versions (or what the action does there) and what uses the packages. Missing: downtime per host (the design's "Downtime" column), which needs the server to say per target what restarts or reboots*
- [x] A long queue keeps the selected action in view *Seen 2026-12-12 on the realistic demo: with 34 actions the level 2 panel was about 3,500 px below the top. Done 2026-12-12: P0 and P1 always shown, P2 and P3 folded behind one row ("28 planned actions · show") while anything is more urgent; from 1280 px the level 2 panel is next to the queue and stays in view while it scrolls, below it on narrower screens; attention, coverage gaps, watchlist and feed freshness in one row below the counts, the data sources at the bottom*
- [x] "Affected services" names the process when there is no unit *Seen 2026-12-12: on hosts without systemd (the demo containers) procmaps reported nginx as "other processes". Done 2026-12-12: procmaps groups other processes by process name (`command`, up to 32 names)*
- [ ] The pages Actions, Assets, Journal and Feeds: the navigation shows them, not yet clickable
- [ ] "Plan this action" (with M6) and "Show evidence" (level 3): shown, not yet clickable; the panel names the CLI command instead
- [ ] Level 3 evidence panels: advisories, exact versions, finding state history
- [ ] Data sources credited in the UI wherever their data is shown, and on an about/feeds page *2026-12-10: credited under feed freshness on the overview; since 2026-12-12 in full at the bottom of the overview*: Debian Security Tracker, CISA KEV, FIRST EPSS, endoflife.date (as in `provenum feeds` and `docs/feeds.md`)
- [ ] Asset detail page (host → units/containers → components, coverage per collector)
- [ ] Dark mode (the first stage follows the light design only), keyboard navigation, responsive
- [ ] Ecosystems, states, reasons and data source credits come from the API, not fixed Debian cases, so that M3b adds Ubuntu without rework (ADR 0012)

**Acceptance:** met on Debian hosts. A new user answers "what do I do today and why?" from the home screen without clicking, and "where does X run, am I affected?" from the search in under a minute (ADR 0015); install-to-first-action in < 15 minutes following the README on a fresh Debian 12 VM, **without installing anything on the scanned hosts** (SSH temporary mode).

---

## ADR 0013 step 2b (after M4, before M3b and v0.1)

Moved here from M3a on 2026-12-10: all ADR 0013 targets are met with step 2a, and 2b is an internal
rebuild that the web UI does not need. It comes before M3b, whose restart gap builds on the rows
kept for a restart.

- [ ] Asset sources, the join of installed versions with the shared assessments, the history
      (asset and assessment events), the finding keys (asset, ecosystem, source, advisory) in the
      API, and the migration ([ADR 0013](adr/0013-shared-assessments.md), amendment)
- [ ] Rows kept for a restart: the **oldest version whose files are still loaded** stays; a newer
      version installed in between does not replace it while the process keeps running. When the
      version before an upgrade is unknown (first scan), no row is kept (known gap, M3b). Tests
      for both cases: u1 → u2 → u3 between two scans with a service running since u1 keeps u1;
      an unknown previous version keeps nothing
- [ ] Steps 3 (incremental rematch) and 4 (rest of the SQL aggregation) of ADR 0013, if a
      measurement still needs them
- [ ] Measured with loadgen before and after (1,000 hosts, same targets as step 2a)

---

## M3b — Ubuntu (after M4, ADR 0012)

- [ ] Canonical OSV import (`Ubuntu:*`, `Ubuntu:Pro:*`), Ubuntu priority; real excerpts (CC BY-SA 4.0, attributed); fuzz target
- [ ] Reason "fix only via Ubuntu Pro" for `fix_published`, with the `apt-sources` variant `enable-esm`
- [ ] Ubuntu kernel variants: `linux-signed-*`, `linux-image-*`, `linux-modules-*` → their variant (`linux`, `linux-hwe-*`, `linux-aws`, `linux-azure`, `linux-gcp`, …), with their own tests
- [ ] Livepatch: collector field for enabled live patches (`/sys/kernel/livepatch`); kernel findings `unconfirmed` and no `host-reboot` while one is active
- [ ] Container package matching for Ubuntu-based images
- Container package matching for Debian-based images: moved to M4 step 2.5 (ADR 0015, 2026-12-13); the container action kinds stay below
- [ ] Container action kinds: `image-refresh` (digest via local data only for now), `image-rebuild` (origin rules), with container package matching (moved from M3a, ADR 0012)
- [ ] Restart needed for upgrades before the first scan (known gap, ADR 0010, decided 2026-12-07; moved from M3a, ADR 0012): collect process start times (`/proc/<pid>/stat`) and the upgrade history from `/var/log/dpkg.log` (read-only). A process that started before the upgrade that replaced its files opens the advisories whose fix lies between the previous and the current version, with "restart needed"; without a log entry, `service-restart` with "restart needed, security relevance unknown", not downgraded to P3
- [ ] Web UI: Canonical's data credited where it is shown and on the about/feeds page (CC BY-SA 4.0, attribution); Ubuntu-specific reasons ("fix only via Ubuntu Pro") and Livepatch states checked in the UI; container actions (`image-refresh`, `image-rebuild`) checked in the UI

**Acceptance (M3b, ADR 0012, ADR 0015):** **KEV and backport cases (Ubuntu part):** as in M4 step 2 for Ubuntu: the KEV cases complete, at least 5 backport cases, 3 "not affected", 1 "unknown", answered by `provenum where` (replaces the sample of about 25 arbitrary findings, ADR 0015). **Recall:** the M3a recall run repeated for Ubuntu with an older `ubuntu:24.04` image pinned by digest, including the kernel. **Containers and restarts (moved from M3a, ADR 0012):** on a test host with running containers, findings of Debian- and Ubuntu-based images are found and lead to `image-refresh`/`image-rebuild`; a service started before an upgrade installed before the first scan is reported as needing a restart.

---

## v0.1 release (after M3a, M4 and M3b, ADR 0012)

Released only when M3a, M4 and M3b are complete, each with its acceptance.

- [ ] README quickstart with screenshots; first GitHub release with signed binaries, `.deb`, SBOM
- [x] Branch protection on `main` with the CI jobs as required checks, as soon as the repository is public (not available for this private repository on the current GitHub plan) *Public since 2026-12-09; ruleset active since 2026-12-09 with the six required checks, secret scanning with push protection on; settings in [repository.md](repository.md)*
- [ ] Licence of the Debian Security Tracker data clarified (ADR 0009, ADR 0011): test data excerpts, passing the data on in the offline bundle, licence or attribution; docs, fixtures and the offline export follow the answer
- [ ] Scan schedule and daily rematch follow the wall clock after a pause of the machine (standby, a paused VM): `sleepUntil` in `internal/server/scan` and the day timer in `internal/server/match` wait with monotonic timers, which do not count the pause, so due scans run that much later instead of right after the pause. Wait in short steps (as the feed scheduler's minute ticker does) and compare with the wall clock; test with a fake clock that jumps *Found 2026-12-11: the demo on WSL showed "last scan 2 h ago" after the laptop slept; the server had run throughout*
- [ ] KEV with CISA's GitHub repository `cisagov/kev-data` as fallback source (requested 2026-12-13 after cisa.gov refused the test VM with HTTP 403; no working around blocks). Checked 2026-12-13: the repository belongs to CISA's verified GitHub organisation, is CC0 like the catalog and was byte for byte identical that day (`catalogVersion` 2026.12.11). Its README says "within minutes", but over the last 30 catalog versions the commit came 53 min to 12 h after `dateReleased` (median about 3 h, 8–12 h in five of the last eight). Decided 2026-12-13 because of that lag: **cisa.gov stays first, `cisagov/kev-data` only as the fallback** when cisa.gov fails (refused, unreachable, invalid data); `provenum feeds` and `GET /api/v1/feeds` show the source the current data came from; the credit stays CISA (CC0)
- [ ] Feed import: a bundle replaces newer data of feeds without a data date (endoflife, debian-security-support) *Seen 2026-12-13: importing a bundle checked 17 h earlier replaced the server's endoflife data checked 5 min before (9,560 → 9,539 records). Compare the time the data was checked when there is no data date*
- [ ] Wall clock stepping backwards (an NTP step, a resumed VM; on the WSL development machine about 2.9 s every 32 s, measured 2026-12-13) breaks two orderings by wall-clock time. Both showed up as flaky tests, about 1 run in 40 each, and are to be resolved for good before v0.1 (decided 2026-12-13): the cause fixed and shown by a test with a clock that steps back, not hidden by retries or longer waits:
  - **Feed failures hidden:** `feeds.Status.Failing()` ignores an error whose time is before the last success; after a step back a fresh failure looks older than the previous success, the API leaves `last_error` out and `provenum feeds sync` says `unchanged` instead of `failed` (`TestFeedsListAndSync`). Fix: "the latest attempt failed" as a state of its own (cleared by every success, also by an import), not a comparison of times
  - **Scan rejected as older:** ingest orders snapshots by the server's receipt time (ADR 0007 amendment) and rejects one received "before" the last ingested; after a step back the next scan of the host fails with "snapshot was received before the last one ingested" (`TestScanJournalAndInventory`). Fix: order the ingests of one host by a sequence the server assigns (per host, under the ingest lock), keeping the receipt time for display and staleness only
- [ ] Third-party licence notices shipped with the binaries and packages (Go modules, the web UI's npm runtime dependencies and fonts): so far only the two font licences are served by the UI under `/licenses/`
- [ ] arm64 on real hardware (ADR 0008): an arm64 target in SSH installed mode (arm64 `.deb` via the role) and in temporary mode with `/tmp` noexec, steps 2–4 of `tools/testvm/hetzner/ACCEPTANCE.md`; the arm64 server package installed, initialised and started, with login and one scan

**Acceptance:** arm64 packages are released only after the run on real arm64 hardware has passed (ADR 0008); otherwise v0.1 ships amd64 only.

---

## M5 — Container registries and versions → v0.2

- [ ] Registry client (Distribution API, token auth, Docker Hub rate-limit aware, per-repo cache, optional credentials)
- [ ] Digest drift for running tags; newer tags in same track; patch/minor/major classification
- [ ] Image → product mapping for upstream EOL; `image-version-bump` actions
- [ ] Context labels (`env`, `exposure`, `criticality`) as explainable priority modifiers
- [ ] UI: Journal view, Watchlist, label filters, owner per asset

**Acceptance:** for 120 test containers, outdated images and new digests are reported correctly; registry calls ≤ 1 per unique repo per sync interval.

---

## M6 — MCP server and `provenum watch` → v0.3

- [ ] Events + SSE stream
- [ ] `provenum mcp` (stdio) with read tools: `fleet_summary`, `list_actions`, `get_action`, `get_asset`, `explain_finding`, `check_versions`, `search_journal`
- [ ] Immutable, hashed plans + `plan_action`, `submit_plan`, `get_operation` (no execution yet — plans end in `awaiting_approval`)
- [ ] `ai` tokens can never hold `approve`; approval requires interactive human session
- [ ] `provenum watch`: login, live stream, approve/reject with diff view; approval bound to plan hash
- [ ] Docs: using Provenum with Claude Code / other MCP clients

**Acceptance:** an MCP client can find the top P0 action, explain it, create and submit a plan; tests prove approval via MCP / `ai` token is impossible; `watch` shows the plan and can approve/reject.

---

## M7 — Agent mode (optional collection mode) → v0.4

- [ ] Internal CA; enrollment tokens (`provenum token create --enroll`); `provenum agent enroll`
- [ ] Agent API `/api/agent/v1/snapshot` (gzip JSON, hash-based heartbeat), mTLS, certificate rotation
- [ ] Agent runtime: calls the same collectors, schedule with jitter, inotify trigger on dpkg status, Docker events trigger, retry with backoff
- [ ] Hardened systemd unit; agent package; switching a host between modes keeps its history
- [ ] loadgen covers agent mode

**Acceptance:** a host switched from SSH installed mode to agent mode keeps its asset identity and journal; package changes appear within 1 minute; agent mode and SSH mode hosts coexist in one installation.

---

## M8 — Remediation (agent mode only) → v0.5

- [ ] `provenum agent executor` as separate unit; local unix socket; verifies signature, nonce, expiry, allowlist itself
- [ ] Steps: `apt_upgrade`, `service_restart`, `compose_recreate`, `health_check`, named `pre_hook`/`post_hook`
- [ ] Rollout: canary → health check → pause for approval → batches
- [ ] Best-effort rollback (apt previous version, compose previous digest), clearly labelled
- [ ] Verification: `remediated` only after a fresh successful scan
- [ ] Full audit log; operation timeline in UI and watch

**Acceptance:** end-to-end on test hosts: AI proposes, human approves in `watch`, canary runs, failure triggers rollback, everything visible in journal and audit log; replayed or expired jobs are rejected (tested); hosts in SSH or upload mode are never offered execution.

---

## Later

- RHEL family (Rocky, Alma, RHEL) and Alpine; Podman rootless
- Postgres backend; OIDC login; RBAC by label
- Compliance evidence export (journal + actions over time)
- OS release upgrade assistant (e.g. Debian 11 → 12 readiness report)
- Kubernetes; language-package scanning; plugin interface
- Notifications (Matrix/Slack, webhooks) for new P0 actions
- Signed offline bundles: the exporting server signs a bundle with its own key, and an offline server accepts only bundles signed by keys it was given (decided 2026-12-07). Today's SHA-256 sums detect damage, not a rewritten manifest
- `listen` on a unix socket, for a TLS proxy on the same host (`insecure_http` stays for proxies elsewhere)
- Cleanup of containers whose runtime is no longer installed (collector `skipped`): today they stay as stale rows (ADR 0007). Either a command (`provenum hosts forget-containers HOST --runtime docker`, journaled as removed with the reason and audited) or a rule (drop them after the runtime was reported `skipped` for N days, journaled as removed with that reason)

## Explicitly not planned

Own vulnerability database, own scanners for every language ecosystem, AI chat inside the web UI,
SaaS / multi-tenancy, Web3 support, monitoring/logging features. Sending e-mail: Provenum sends no
e-mail at all (decided 2026-12-06); notifications go to webhooks or chat systems.
