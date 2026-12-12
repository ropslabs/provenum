# Actions

Actions are what Provenum tells you to do: "upgrade openssl on 41 hosts", "restart nginx.service
on web-03", "reboot db-01", "migrate 9 hosts off Debian 11". Findings ([findings.md](findings.md))
are the evidence underneath. Each action has a priority from P0 to P3 and the reasons for it.

Actions are recomputed after every match of a host, after every import of CISA KEV or EPSS, and
when a host is archived or restored.

## Showing actions

The CLI follows the levels of ARCHITECTURE §6: the summary, the queue, then an action's hosts,
then the evidence.

```sh
provenum actions --summary                # where the fleet stands, and what no action covers
provenum actions                          # open actions, most urgent first, with the first reasons
provenum actions --priority P0,P1         # filters: --kind package-upgrade, --host web-01
provenum actions --closed                 # closed actions (--all: open and closed)
provenum actions show a65d2f998b36        # every reason, every host: priority there, what changes, what uses it
provenum actions show a65d2f998b36 --raw  # plus the evidence of every finding
provenum actions --watchlist              # advisories without a fix, counted per package
provenum actions --watchlist --raw        # plus their IDs, and the known exploited ones with what CISA says
provenum actions --unconfirmed            # findings Provenum cannot decide reliably, to review
```

Every command takes `--json`. Example:

```
P1  Upgrade openssl · 2 Debian bookworm hosts
    closes 1 CVE
    a65d2f998b36 · package-upgrade · web-01, web-02
    impact: restart after the upgrade: nginx.service
```

The queue (level 1) shows per action its title, what and where ("Upgrade openssl · 2 Debian
bookworm hosts"; one host: its name), and under it its effect, what it achieves ("closes 3 CVEs,
1 known exploited", "23 fixes waiting"); in the API `title` and `effect`. Why it has its priority
is level 2: `show ID` lists every reason.

**Actions and counts first** ([ADR 0014](adr/0014-actions-and-counts-before-cves.md)): the
summary (level 0), the queue (level 1) and an action's hosts (level 2) name packages, hosts,
priorities and the reasons for them, but no single CVE or other advisory: they count them. The
IDs start with the evidence (level 3: `show ID --raw`, `?evidence=true`) and the raw watchlist
(`--watchlist --raw`, `?raw=true`). This holds for the API responses of these levels too, so an AI
agent reading the JSON sees the same.

`show` lists each host with its own priority, what the action changes there (`libssl3 3.0.22-1~deb12u2
→ 3.0.23-1~deb12u1`) and what uses the packages. A `package-upgrade` names the installed binary
packages of the source that lack the fix, each with the version apt would install (its candidate);
`--json` has them per host as `packages` (`name`, `arch`, `from`, `to`), every architecture. For
the kernel that is the meta package (`linux-image-amd64 6.1.192-3 → 6.1.199-1`): a kernel fix comes
as a new image package, not as an upgrade of the running one. What uses the packages is shown as "used by nginx.service",
"privileged program … (not running)", "not in use by a running process", or why use is unknown. `--raw` adds, per
finding: the advisory, installed, fixed and candidate versions, the finding's own priority and its
basis, KEV and EPSS data with their dates (for KEV also CISA's required action and notes), the
tracker's status, the finding's history and links to the advisory, and credits the data sources.

API (scope `read`):
- `GET /api/v1/actions`: the queue; query `status` (`open`, the default; `closed`; `all`),
  `priority` (`P0`…`P3`, repeated or comma-separated), `kind`, `host` (a host name).
- `GET /api/v1/actions/{id}`: one action with its targets; `?evidence=true` adds the findings'
  evidence and the data sources.
- `GET /api/v1/summary`: the summary (below).
- `GET /api/v1/watchlist`: the watchlist (below), counted per package; `?raw=true` adds every
  advisory ID (`advisory_ids`) and the known exploited vulnerabilities no action fixes with CISA's
  texts (`kev_without_fix`).
- `GET /api/v1/unconfirmed`: the unconfirmed findings (below), every advisory listed.

## Summary

`provenum actions --summary` (level 0) says in one sentence where the fleet stands, then lists
what the queue does not show. Example:

```
4 hosts: 3 open actions (2 P0, 1 P1) on 3 hosts; 2 known exploited vulnerabilities without a fix to install; 2 published fixes not installable; 4 findings unconfirmed, to review; 1 host with coverage gaps; feed data current.

Actions: 2 P0, 1 P1 on 3 hosts. Queue: provenum actions

Known exploited (CISA KEV), no fix to install: 2 vulnerabilities on 4 hosts
  1 in libxml2 (Debian bookworm) on app-01, db-01, web-01, web-02 · no fix in Debian yet (Debian urgency: high) · 1 with known ransomware use
  1 in policykit-1 (Debian bookworm) on app-01 · fix not installable: package lists unknown (aptsources failed)
  What CISA says to do: provenum actions --watchlist --raw

Not installable: 2 published fixes on 1 host: package lists unknown (aptsources failed) (2)

Unconfirmed: 4 findings on 4 hosts, no actions: Debian has not determined yet whether the package is affected (4). Review: provenum actions --unconfirmed

Coverage gaps on 1 host:
  app-01: Package sources could not be read, collector needs root
      Package sources unknown: fixes not checked against them
  Details: provenum hosts show HOST

Feeds: all current.

Watchlist: 2 advisories without a fix on 4 hosts, 1 in CISA KEV. List: provenum actions --watchlist
```

- **Actions**: the open actions by priority, and how many hosts they concern.
- **Known exploited, no fix to install**: findings whose advisory is in CISA KEV and that no action
  fixes: Debian has no fix yet, or the fix is published but not installable for a reason no
  `apt-sources` action covers. "No fix" is not "no urgency" (ARCHITECTURE §5.3): the line comes
  first, counted per source package with its hosts, why no action fixes them and Debian's urgency.
  Each CVE with what CISA says to do (`requiredAction`) and its notes, often the vendor's advisory,
  is evidence: `provenum actions --watchlist --raw`. A KEV entry that Debian rates `unimportant` is not listed here: CISA lists the
  vulnerability, Debian's urgency says whether its package is the affected configuration. Without
  a fix it is under **Unconfirmed** (below); with a published fix that is not installable it is a
  P1 `apt-sources` action or counted under **Not installable**.
- **Not installable**: published fixes that are not installable on hosts without a host-wide cause
  (a host with one has an `apt-sources` action), counted by cause:
  - `package lists unknown (aptsources failed)`;
  - `package lists not readable` (a list apt uses could not be read);
  - `not in the configured package sources`;
  - `only an older version in the package sources` (a mirror behind, or a suite that is not
    configured). Provenum does not evaluate apt pinning, so a pin is not a cause of its own;
  - `candidate version not comparable`.

  The finding's own reason has the details (`provenum actions show ID --raw` on the
  `package-upgrade` of its source, whose "not closed" lines count them by cause).
- **Unconfirmed**: findings Provenum cannot decide reliably (ADR 0010), counted by cause, with how
  many are in CISA KEV. They create no actions; `--unconfirmed` lists them for review.
- **Coverage gaps**, per host, in short and plain words ("Usage data incomplete, collector needs
  root", "No vulnerability data for Ubuntu 24.04.5 LTS yet", "Data out of date: last snapshot 27 h
  ago"): no snapshot yet, a failed last scan, no snapshot for longer than `asset_stale_after`,
  failed or stale collectors, and what the match could not cover (no advisory data for the release,
  lists not readable, the kernel, unknown OS support…). The technical detail of each gap (the
  collector's error, dates, the exact cause) is in the host detail: `provenum hosts show HOST`,
  `GET /api/v1/hosts/{name}`, field `gaps` (`short`, `detail`). Unknown is not absent (principle
  8): a host with gaps may have more to do than it shows.
- **Debian security support ended**: installed source packages whose security support Debian
  ended before the release's (`debian-security-support`, ADR 0010), with their hosts, the date
  (or "date not stated"), Debian's reason and how many open advisories they have there (counted;
  the JSON too). No further
  fixes will come for them; their advisories without a fix are not on the watchlist. Example:

  ```
  Debian security support ended, no further fixes (debian-security-support):
    libxml2 (Debian bookworm) on web-01, web-02 · 2 open advisories, 1 in CISA KEV
        date not stated · Unsuitable
  ```
- **Support ending**: OS releases whose security support ends within 90 days, with their hosts.
  Ended support is an `os-migration` action. Source packages whose Debian security support ends
  within 90 days get a line of their own ("Security support ending: nodejs (Debian bookworm) on
  app-01, ends 2027-01-31 (EOL upstream)").
- **Feeds**: whether every feed is current; stale, failing or never imported feeds are named.
- **Watchlist**: how many advisories have no fix.

Unconfirmed findings are counted only in their own line, not in the others.

## Watchlist

`provenum actions --watchlist` counts the advisories Debian has no fix for yet, most relevant
first: those in CISA KEV, then the most advisories that are not `unimportant`. One line per source
package with its hosts; for the running kernel one line per host and kernel (ADR 0010):

```
libxml2 (Debian bookworm) on app-01, db-01, web-01, web-02: 2 advisories without a fix, 1 in CISA KEV, 1 unimportant
linux on web-01 (running kernel, source version 6.1.158-1, Debian bookworm): 312 advisories without a fix, 1 in CISA KEV, 40 unimportant
```

`--raw` (level 3) first lists the known exploited vulnerabilities no action fixes, each with its
name, hosts, packages, why no action fixes it, its KEV dates and what CISA says to do, then the
watchlist with up to five advisory IDs per package (`--json` lists every one, also the kernel's):

```
Known exploited (CISA KEV), no fix to install:
  CVE-2099-0666  libxml2 Use-After-Free Vulnerability
      on app-01, db-01, web-01, web-02 · libxml2 (Debian bookworm) · no fix in Debian yet (Debian urgency: high)
      in CISA KEV since 2099-01-15, known ransomware use, due 2099-02-05
      CISA: Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.
      notes: https://security-tracker.debian.org/tracker/CVE-2099-0666

libxml2 (Debian bookworm) on app-01, db-01, web-01, web-02: 2 advisories without a fix, 1 in CISA KEV, 1 unimportant
    CVE-2099-0666, CVE-2099-0777
```

A watchlist entry becomes a `package-upgrade` when Debian publishes a fix. Packages whose Debian
security support ended are not on the watchlist: they are listed on the summary instead. `unimportant` advisories
(Debian: minor, or not reachable in the package) appear only here while they have no fix.

## Kinds

| Kind | One per | Created when |
|---|---|---|
| `package-upgrade` | ecosystem and source package (e.g. openssl in Debian bookworm) | apt on at least one host offers a fixed version (`fix_available`) |
| `service-restart` | host | a fix is installed, but a service or process still uses the old files; or any service still uses replaced files |
| `host-reboot` | host | a fixed kernel is installed but not running; or a newer kernel is installed, or `/run/reboot-required` exists |
| `os-migration` | OS release (e.g. Debian 11) | the release's support has ended, or ends within 90 days ([findings.md](findings.md#support-of-the-os-release)) |
| `apt-sources` | host and cause (`variant`) | a fix is published but apt cannot install it (`fix_published`) because of the host's package sources (below) |

An action keeps its ID while it is needed, also when hosts join or leave it; when it is needed
again later, it reopens with the same ID. Unconfirmed findings create no action. Archived hosts
are left out.

A `package-upgrade` names what it closes: "closes 1 CVE", "closes 3 CVEs", or "closes 2 of 3 CVEs"
when the version apt offers does not fix every open advisory of the package on its hosts. It then
counts the others by why they stay open ("not closed", API `not_closed`, level 2): "1 CVE: no fix in
Debian yet" or "1 CVE: fix not installable: security repository not configured …". Its impact names the services that use the package
("restart after the upgrade: nginx.service"), or "reboot needed after the upgrade" for the kernel.

### Package sources (`apt-sources`)

When apt cannot install a published fix, the finding is `fix_published` and no upgrade is possible
yet. If the cause lies in the host's package sources, the host gets one `apt-sources` action per
cause, named by its `variant`:

| Variant | Cause | Title |
|---|---|---|
| `refresh` | the apt lists are older than `apt_lists_max_age` (default 48 hours, [server.md](server.md)); the host has no lists of its release at all; or the security suite is configured but has no list | "Refresh package lists · web-01", effect "3 fixes waiting"; the cause ("apt lists 9 days old") is its first reason |
| `add-security` | the security suite is not configured (`/etc/apt/sources.list*`) | "Add security repository bookworm-security · web-01", effect "3 fixes waiting" |

A missing list is not a missing repository: Provenum reads the configured sources (suites only,
never URIs) to tell them apart. When it cannot (an older `provenum-collect`, an unreadable sources
file), a missing security list makes `add-security` with the reason "the security repository is
not configured, or apt update has not run since it was added".
| `enable-esm` | the fix exists only via Ubuntu Pro | with Ubuntu support (M3b) |

Its priority is the highest of the host's open `fix_published` findings: a KEV fix that apt cannot
install makes a P0 `apt-sources` action. The target lists the fixes waiting ("fixes waiting:
openssl (2 CVEs), policykit-1 (1 CVE)"). Provenum cannot tell which cause blocks which fix, so with
both causes a host gets both actions, with the same findings. Once the sources are fixed, the next
scan closes the action and opens the `package-upgrade`.

A cause without a `fix_published` finding makes no action: nothing is missing. A `fix_published`
finding without one of these causes (aptsources failed, a list that could not be read, a pinned
package, a lagging mirror) makes no
action; its reason is on the finding and in the `package-upgrade` of its package ("… not closed by
this upgrade: …").

## Priority

| Priority | When |
|---|---|
| P0 | A vulnerability in CISA KEV, whether its package is in use or not (also when apt cannot install its fix yet: `apt-sources`) |
| P1 | EPSS ≥ 0.1 or Debian urgency `high`; OS release support has ended; in CISA KEV, but Debian urgency `unimportant` |
| P2 | Other fixable vulnerabilities; OS release support ends within 90 days |
| P3 | Debian urgency `unimportant` (unless in KEV); P2 findings not in use (below); restarts and reboots no finding waits for |

An action has the highest priority of the findings it resolves. A restart or reboot that a fix
waits for has that fix's priority: a KEV fix not yet restarted is P0.

**Not in use.** A finding not in KEV goes down one level (P1 → P2, P2 → P3) when the scan shows
that no running process (outside containers) has its packages loaded. Only one level: not in use
is not "not exploitable" — an attacker can start the program, and a cron job can run it after the
scan. It is never lowered:
- to a package with a privileged program (setuid, setgid or file capabilities, such as `sudo`,
  `pkexec`, `ping`): such programs are exploited by starting them, whether they ran at scan time
  or not;
- when Provenum cannot tell (procmaps or the `privileged` collector failed or did not run; both
  need `provenum-collect` to run as root).

Within one priority, actions whose packages are in use on more hosts come first.

## Reasons

Every action lists what decides its priority (level 2: "why" in `show`, "Why this priority" in the
UI) and what that decision lacks. Advisories with the same basis are counted together, the
strongest basis first (KEV, then the highest EPSS score), up to three, then "and 4 more CVEs at
P1"; the IDs are in the evidence (ADR 0014):
- `in CISA KEV since 2022-06-27`
- `2 CVEs: in CISA KEV since 2099-01-20; Debian urgency: unimportant, likely not the affected
  configuration (KEV: P1 instead of P0) (2 of 3 hosts)`
- `EPSS 0.42 (2026-12-07); Debian urgency: medium (1 of 2 hosts)`
- `used by nginx.service, php-fpm8.2` (a unit, or the process name when the process runs outside
  a systemd unit; "other processes" for snapshots without process names)
- `not in use by a running process (P1 → P2)`
- `no CISA KEV data yet: priority without it`, `EPSS data is stale (last checked …)`

Why a priority was *not* lowered decides nothing, so it is evidence (level 3, `show ID --raw`, the
finding's own reasons): `privileged program /usr/bin/sudo (setuid, setgid or capabilities): not
lowered`, `use unknown (procmaps failed): not lowered`, `not in use by a running process (KEV:
stays P0)`.

A restart lists per service how many advisories wait for it ("cron.service: replaced files of
libxml2:amd64 (1 CVE)").

EPSS scores are shown with their date. EPSS is provided by FIRST
([www.first.org/epss](https://www.first.org/epss/)); see [feeds.md](feeds.md#credits) for all
sources.

## Unconfirmed findings

`provenum actions --unconfirmed` lists the findings Provenum cannot decide reliably, grouped by
source package and cause (the running kernel: per host), CISA KEV first, with the findings' own
reasons and their advisories:

```
libxml2 (Debian bookworm) on app-01, db-01, web-01, web-02: 1 advisory, 1 in CISA KEV, KEV listed, Debian rates unimportant (likely not the affected configuration)
    tracker: https://security-tracker.debian.org/tracker/CVE-2099-0555
    CVE-2099-0555
libxml2 (Debian bookworm) on app-01, db-01, web-01, web-02: 1 advisory, Debian has not determined yet whether the package is affected
    Debian has not determined yet whether libxml2 in bookworm is affected
    CVE-2099-0888
```

Causes (ADR 0010):
- `KEV listed, Debian rates unimportant (likely not the affected configuration)`: in CISA KEV,
  Debian urgency `unimportant` and no fix in Debian. Debian assigns `unimportant` when its package
  is not the affected configuration; CVE-2026-123158 in OpenSSH, for example, concerns only builds
  with musl and without PAM. The tracker link shows Debian's note. With a fix, such a finding is
  part of a P1 `package-upgrade` (not P0), or of a P1 `apt-sources` action when apt cannot install
  the fix; the reasons name both assessments;
- `Debian has not determined yet whether the package is affected` (tracker status `undetermined`);
- `unknown tracker status`;
- `the fixed version is not a valid Debian version` / `the installed version is not a valid Debian
  version`;
- `the running kernel is not from a Debian package` (compared with the newest installed image).

They create no actions: a false positive costs more trust than a missing finding (principle 2).
They are decided by the next match after the data allows it, for example when Debian determines
the status. Review them against the Debian Security Tracker (`provenum actions --unconfirmed
--json` has every advisory).
