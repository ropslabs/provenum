# Actions

Actions are what Provenum tells you to do: "upgrade openssl on 41 hosts", "restart nginx.service
on web-03", "reboot db-01", "migrate 9 hosts off Debian 11". Findings ([findings.md](findings.md))
are the evidence underneath. Each action has a priority from P0 to P3 and the reasons for it.

Actions are recomputed after every match of a host, after every import of CISA KEV or EPSS, when
a host is archived or restored, and when the watchlist changes.

**Alerts and routine updates** ([ADR 0015](adr/0015-inventory-first.md)). Only actions with
priority P0 or P1 are **alerts**: known exploited vulnerabilities (CISA KEV), what the operator put
on the [watchlist](#watchlist), a very likely exploited one (EPSS) on a package in use, and an OS
release whose support has ended. They are the queue.
Everything else is a **routine update**: one line per host ("web-03 · 41 packages pending · then
restart nginx.service") and one for the fleet ("12 hosts have pending updates → apt upgrade"),
without advisory counts. The P2 and P3 actions behind the routine updates are still computed and
listed on request (`--priority P2,P3`).

## Showing actions

The CLI follows the levels of ARCHITECTURE §6: the summary, the queue, then an action's hosts,
then the evidence.

```sh
provenum actions --summary                # where the fleet stands, and what no action covers
provenum actions                          # the alerts, most urgent first, then the routine updates per host
provenum actions --priority P2,P3         # the actions behind the routine updates (all: every priority)
provenum actions --host web-01            # filters: --kind package-upgrade, --priority P0
provenum actions --closed                 # closed actions (--all: open and closed)
provenum actions show a65d2f998b36        # every reason, every host: priority there, what changes, what uses it
provenum actions show a65d2f998b36 --raw  # plus the evidence of every finding
provenum actions --no-fix                 # advisories without a fix yet, counted per package
provenum actions --no-fix --raw           # plus their IDs, and the known exploited ones with what CISA says
provenum actions --unconfirmed            # findings Provenum cannot decide reliably, to review
provenum watchlist add CVE-2024-4577      # watch a CVE (or --package php8.2, --image 'php:*'); list, remove ID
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
IDs start with the evidence (level 3: `show ID --raw`, `?evidence=true`) and the raw "No fix yet"
list (`--no-fix --raw`, `?raw=true`). This holds for the API responses of these levels too, so an AI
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
- `GET /api/v1/actions`: the queue, by default the alerts (P0 and P1); query `status` (`open`, the
  default; `closed`; `all`), `priority` (`P0`…`P3`, repeated or comma-separated, or `all`),
  `kind`, `host` (a host name).
- `GET /api/v1/actions/{id}`: one action with its targets; `?evidence=true` adds the findings'
  evidence and the data sources.
- `GET /api/v1/summary`: the summary (below).
- `GET /api/v1/routine`: the routine updates (below), one line per host.
- `GET /api/v1/no-fix`: "No fix yet" (below), counted per package; `?raw=true` adds every
  advisory ID (`advisory_ids`) and the known exploited vulnerabilities no action fixes with CISA's
  texts (`kev_without_fix`). `GET /api/v1/watchlist` answers the same for one more release, with
  the headers `Deprecation: true` and a `Link` to `/api/v1/no-fix`; then it returns the operator's
  watchlist.
- `GET /api/v1/watchlist/entries`: the operator's [watchlist](#watchlist) with where each entry
  stands; `POST` (`{"kind":"cve","value":"CVE-2024-4577"}`; kinds `cve`, `package` for a source
  package, `binary`, `image`) adds an entry and `DELETE /api/v1/watchlist/entries/{id}` removes
  one, both with the scope `plan`. A `package` that names a binary package is stored as its source:
  the answer then carries `resolved_from` (`"libssl3"`) and `note` (`"libssl3 → watching source
  openssl"`); a name built from several sources is refused (400).
- `GET /api/v1/unconfirmed`: the unconfirmed findings (below), every advisory listed.

## Summary

`provenum actions --summary` (level 0) says in one sentence where the fleet stands, then lists
what the queue does not show. Example:

```
4 hosts: 3 alerts (2 P0, 1 P1) on 3 hosts; routine updates on 3 hosts; 2 known exploited vulnerabilities without a fix to install; 2 published fixes not installable; 4 findings unconfirmed, to review; 1 host with coverage gaps; feed data current.

Alerts: 2 P0, 1 P1 on 3 hosts. Queue: provenum actions
Routine: 3 hosts have pending updates → apt upgrade (1 host unknown). Per host: provenum actions
  1 of them then needs a restart or reboot
  1 of them: security repository not configured (no source for bookworm-security)

Known exploited (CISA KEV), no fix to install: 2 vulnerabilities on 4 hosts
  1 in libxml2 (Debian bookworm) on app-01, db-01, web-01, web-02 · no fix in Debian yet (Debian urgency: high) · 1 with known ransomware use
  1 in policykit-1 (Debian bookworm) on app-01 · fix not installable: package lists unknown (aptsources failed)
  What CISA says to do: provenum actions --no-fix --raw

Not installable: 2 published fixes on 1 host: package lists unknown (aptsources failed) (2)

Unconfirmed: 4 findings on 4 hosts, no actions: Debian has not determined yet whether the package is affected (4). Review: provenum actions --unconfirmed

Coverage gaps on 1 host:
  app-01: Package sources could not be read, collector needs root
      Package sources unknown: fixes not checked against them
  Details: provenum hosts show HOST

Feeds: all current.
```

- **Alerts**: the open alerts by priority, and on how many hosts one is P0 or P1, container
  alerts included (below).
- **Routine**: how many hosts have pending updates, how many of them then need a restart or a
  reboot, and how many their package sources keep back, by cause; hosts whose pending updates are
  unknown are counted apart (below, Routine updates).
- **Known exploited, no fix to install**: findings whose advisory is in CISA KEV and that no action
  fixes: Debian has no fix yet, or the fix is published but not installable for a reason no
  `apt-sources` action covers. "No fix" is not "no urgency" (ARCHITECTURE §5.3): the line comes
  first, counted per source package with its hosts, why no action fixes them and Debian's urgency.
  Each CVE with what CISA says to do (`requiredAction`) and its notes, often the vendor's advisory,
  is evidence: `provenum actions --no-fix --raw`. A KEV entry that Debian rates `unimportant` is not listed here: CISA lists the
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
  fixes will come for them; their advisories without a fix are not on "No fix yet". Example:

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

Unconfirmed findings are counted only in their own line, not in the others. Advisories without a
fix are not counted on the summary (ADR 0015): `provenum actions --no-fix` lists them.

### Container alerts

What an image fixes is an [image action](#images-image-refresh-image-rebuild) (since ROADMAP M3b
PR 7), and so is a fix only Ubuntu Pro has (`image-rebuild` of variant `ubuntu-pro`, since PR 7b).
A **running** container with an open finding in CISA KEV (P0) or on the watchlist (P1: a CVE,
source or binary package entry, or an image entry for the container's image, which watches every
open finding in it) that **no image fixes**, because its distribution has no fix yet, is a
container alert, one per container: the containers' counterpart of the hosts' known exploited
vulnerabilities without a fix. The summary, the queue (`provenum actions`,
`GET /api/v1/summary` field `container_alerts`) and the overview show them among the alerts of
their priority; on the overview the title opens the container
([assets.md](assets.md#one-container-assetshostshostcontainersname): its open findings per source
package and its packages):

```
P0  Mitigate in image nginx:1.27 · web-01: no fix in Debian yet
    1 CVE in CISA KEV (openssl) · no fix in Debian yet: pulling or rebuilding the image does not help
    container web · 1 advisory · no fix in a public image · evidence: provenum where openssl
```

- The title says why nothing can be pulled: "… : no fix in Debian yet" (Ubuntu likewise). A fix
  only Ubuntu Pro has makes no container alert: its `ubuntu-pro` image action carries the priority
  (decided 2026-12-21, ADR 0015).
- The reasons name no advisory ID (ADR 0014); the search for the source package (the `where` page,
  `provenum where`) lists the container's package with its open advisories, and the CVE search
  their state per container. The source is the one of the KEV advisory, else of one a CVE or
  package entry watches, else the first.
- A container alert is not an action: no ID, no plan, no approval. It counts in the alerts (the
  sentence says "2 alerts (1 P0, 1 P1, 1 for a container)", the start page's headline "N urgent
  alerts today") and its host among their hosts.
- No alert for a stopped container, an unconfirmed finding or a KEV advisory Debian rates
  `unimportant` (as on hosts); their findings stay in the search.

## Routine updates

Everything outside the alerts is a routine update: what `apt upgrade` installs, and what follows
it. `provenum actions` lists them after the alerts, one line per host (`GET /api/v1/routine`):

```
Routine updates (apt upgrade), 4 hosts:
  db-01 · add security repository bookworm-security, then apt upgrade
  web-01 · 2 packages pending · then restart nginx.service
  web-02 · 2 packages pending
  app-01 · pending updates unknown: package lists unknown (aptsources failed)
```

- **Pending** counts every installed package whose candidate in apt's lists is newer, whether
  or not it brings a security fix: that is what `apt upgrade` installs. Lists apt does not upgrade
  from by default (`NotAutomatic` without `ButAutomaticUpgrades`, such as experimental) do not
  count, and backports count only for packages installed from there (as `apt list --upgradable`);
  pins are not evaluated (as for findings).
- **Package sources first**: when the host's sources keep fixes back (stale lists, no security
  repository), the line says what to do first ("refresh package lists, then apt upgrade"). An
  `apt-sources` action exists only when an alert waits for it.
- **Then**: the services and processes using packages that upgrade ("then restart nginx.service"),
  what still uses replaced files, and a reboot for a kernel upgrade or one already pending. A
  restart or reboot an alert waits for is that alert's action, not part of the routine line.
- **Unknown**: a host whose package lists are unknown (aptsources failed) is counted apart, never
  as up to date (principle 8). A host whose lists are outdated gets "refresh package lists, then
  apt upgrade"; its pending updates in the Assets view are "unknown" with the cause when none are
  pending ([assets.md](assets.md)). Hosts without a package inventory, and hosts that are not Debian,
  have no routine line; their coverage gaps say why. A host that is not Debian (Ubuntu so far) has
  its pending updates in the Assets view, but no routine line: without advisory data nothing tells
  a routine update from an urgent one.

The JSON of a line has `packages`, `first` and `sources`, `restart` (with `restart_unknown` when
use is not known), `reboot`, `unknown` and `incomplete` (lists that could not be read).

## No fix yet

`provenum actions --no-fix` counts the advisories Debian has no fix for yet, most relevant
first: those in CISA KEV, then the most advisories that are not `unimportant`. One line per source
package with its hosts; for the running kernel one line per host and kernel (ADR 0010):

```
libxml2 (Debian bookworm) on app-01, db-01, web-01, web-02: 2 advisories without a fix, 1 in CISA KEV, 1 unimportant
linux on web-01 (running kernel, source version 6.1.158-1, Debian bookworm): 312 advisories without a fix, 1 in CISA KEV, 40 unimportant
```

`--raw` (level 3) first lists the known exploited vulnerabilities no action fixes, each with its
name, hosts, packages, why no action fixes it, its KEV dates and what CISA says to do, then the
list with up to five advisory IDs per package (`--json` lists every one, also the kernel's):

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

An entry becomes a `package-upgrade` when Debian publishes a fix. Packages whose Debian security
support ended are not on this list: they are listed on the summary instead. `unimportant` advisories
(Debian: minor, or not reachable in the package) appear only here while they have no fix.

Until ADR 0015 this list was called the watchlist; `--watchlist` is still accepted, with a
deprecation note. "Watchlist" is now the list of what the operator watches (below).

## Watchlist

The watchlist holds what you watch: the CVE you just read about, a package, an image. A watched
item with an open finding is an **alert**: P1, and P0 when the advisory is in CISA KEV, on every
host, whether its package is in use or not ([ADR 0015](adr/0015-inventory-first.md)).

```sh
provenum watchlist add CVE-2024-4577        # a CVE
provenum watchlist add --package openssl    # a source package, any version; php* for a pattern
provenum watchlist add --package libssl3    # libssl3 → watching source openssl
provenum watchlist add --binary libssl3     # this one binary package only
provenum watchlist add --image 'php:*'      # the containers of an image (name, reference pattern or digest)
provenum watchlist list
provenum watchlist remove 3
```

```
ID  WATCHING        STATUS                                                                          ADDED       BY
1   CVE-2024-4577   open on 3 hosts: action on 2, no fix yet on 1                                   2026-12-13  token:5f1c…
2   package php8.2  4 advisories open on 3 hosts and in 1 container: action on 3, fix not installable on 1, pull or rebuild the image of 1 container  2026-12-13  session:9a0e…
3   image php:*     12 advisories open in 2 containers: pull or rebuild the image of 2 containers, no fix yet in 1 container; not assessed in 1 container (no vulnerability data for the container's OS yet)  2026-12-13  token:5f1c…
4   CVE-2021-44228  no open finding on the assessed hosts and containers; unknown on 1 host (not assessed)  2026-12-13  token:5f1c…
```

- **What matches**: a CVE entry the findings of that advisory. A package entry is a **source
  package** and matches its findings with every binary package built from it, so one entry holds
  across releases that rename them (`libssl3` on bookworm, `libssl3t64` on trixie, both from
  `openssl`). Adding a binary package name watches its source instead and says so
  (`libssl3 → watching source openssl`); a name built from different sources on different hosts is
  refused with both sources named, and a name no host has is kept as a source name, with a note.
  A **binary** entry (`--binary`, in the UI "Binary package only") watches that one binary package
  only, on the releases that have it, and its name with `t64` appended: Debian 13 and Ubuntu 24.04
  renamed the libraries of the 64-bit time_t transition, so `libssl3` also watches `libssl3t64`
  (the watchlist says "also libssl3t64 (renamed for 64-bit time_t)", `also` in the API). `*` stands for any characters and `?` for one (a pattern must
  name at least two characters); a package pattern matches source names (`php*`) and is never
  turned into a source. An **image** entry watches every open finding in the containers of a
  matching image, by the rules of the search (`provenum where`): a name matches the repository's
  last path element in any registry with any tag (`nginx` matches `nginx:1.27` and
  `ghcr.io/org/nginx:2`), a reference or tag pattern matches Docker Hub's `docker.io/library/` with
  or without it (`php:*`, `nginx:1.27*`; without a tag any tag), and a digest (`sha256:…`) the
  image ID or a repository digest. A CVE or package entry matches in containers too. The "Watch"
  button on a package upgrade watches the upgrade's source package.
- **Where it stands**: per entry the hosts where an action fixes its findings (the alert is in the
  queue, with the reason "on the watchlist: package php8.2"), where Debian has no fix yet, where a
  published fix is not installable, and where it is unconfirmed (a host with findings in several
  states counts in each). The same for running containers: where Debian has a fix (pull or
  rebuild the image: an [image action](#images-image-refresh-image-rebuild), P1, P0 in CISA KEV), no
  fix yet (a [container alert](#container-alerts)), or unconfirmed; stopped containers with open findings are counted apart and make no alert. Findings
  no action or container alert fixes are named on the summary ("Watched: 1 of 3 entries with
  findings no action fixes") and in the UI. Hosts and containers not assessed (no inventory, not
  Debian, or no advisory data for their release) are named as unknown, never as clean; for an
  image entry, its containers not assessed with why, and "no running container of this image" when
  none runs it.
- **Who**: the list is shared by everyone using the server. Reading needs the scope `read`;
  adding and removing need `plan` (an AI agent may propose what to watch; nothing about it approves
  an operation). Every change is in the audit log with who made it. The web UI has the list on the
  overview and a "Watch" button on a package upgrade.

The watchlist is not `provenum watch`, the terminal client for operations that comes with M6.

## Kinds

| Kind | One per | Created when |
|---|---|---|
| `package-upgrade` | ecosystem and source package (e.g. openssl in Debian bookworm) | apt on at least one host offers a fixed version (`fix_available`) |
| `service-restart` | host | a fix is installed, but a service or process still uses the old files; or any service still uses replaced files |
| `host-reboot` | host | a fixed kernel is installed but not running; or a newer kernel is installed, or `/run/reboot-required` exists |
| `os-migration` | OS release (e.g. Debian 11) | the release's support has ended, or ends within 90 days ([findings.md](findings.md#support-of-the-os-release)) |
| `apt-sources` | host and cause (`variant`) | a fix is published but apt cannot install it (`fix_published`) because of the host's package sources (below) |
| `image-refresh` | upstream image, by repository and tag (e.g. `nginx:1.27`) | a running container of the image has an advisory its distribution fixed ([below](#images-image-refresh-image-rebuild)) |
| `image-rebuild` | own image, by repository (every tag) | the same, for an image the operator builds |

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
| `refresh` | the apt lists are older than `apt_lists_max_age` (default 48 hours, [server.md](server.md)); the security suite's lists are older than 7 days while other lists are newer (a security mirror that stands still); the host has no lists of its release at all; or the security suite is configured but has no list | "Refresh package lists · web-01", effect "3 fixes waiting"; the cause ("apt lists 9 days old") is its first reason |
| `add-security` | the security suite is not configured (`/etc/apt/sources.list*`) | "Add security repository bookworm-security · web-01", effect "3 fixes waiting" |

| `enable-esm` | an Ubuntu host without Ubuntu Pro (no ESM sources) has a fix only Ubuntu Pro has | "Enable Ubuntu Pro (ESM) · ubu-01", effect "1 fix waiting" |

A missing list is not a missing repository: Provenum reads the configured sources (suites only,
never URIs) to tell them apart. When it cannot (an older `provenum-collect`, an unreadable sources
file), a missing security list makes `add-security` with the reason "the security repository is
not configured, or apt update has not run since it was added".

`enable-esm` counts only the findings whose fix only Ubuntu Pro has, and the other causes do not
count them: refreshing the lists does not bring a fix from an archive the host does not have. A
host with esm-infra or esm-apps never gets it ([findings.md](findings.md#ubuntu-hosts)).

Its priority is the highest of the host's open `fix_published` findings: a KEV fix that apt cannot
install makes a P0 `apt-sources` action. The target lists the fixes waiting ("fixes waiting:
openssl (2 CVEs), policykit-1 (1 CVE)"). Provenum cannot tell which cause blocks which fix, so with
both causes a host gets both actions, with the same findings (Ubuntu Pro apart, above). Once the sources are fixed, the next
scan closes the action and opens the `package-upgrade`.

A cause without a `fix_published` finding makes no action: nothing is missing. A `fix_published`
finding without one of these causes (aptsources failed, a list that could not be read, a pinned
package, a lagging mirror) makes no
action; its reason is on the finding and in the `package-upgrade` of its package ("… not closed by
this upgrade: …").

### Images (`image-refresh`, `image-rebuild`)

Container packages are not upgraded in place: a fix in the container's distribution (Debian,
Ubuntu) comes with a new image. One action per image, across hosts, with the running containers
as targets (`targets[].container` next to the host):

```
P0  Pull and recreate nginx:1.27 · 4 containers on 3 hosts
    closes 2 CVEs, 1 known exploited
    a1b2c3d4e5f6 · image-refresh · web-01, web-02, web-03
```

- **Upstream or own.** An image is the operator's own when its reference matches a pattern of
  `images.own` in the server configuration ([server.md](server.md#configuration); the syntax of the
  watchlist's image entries: `registry.example/*`, `ghcr.io/org/*`), or when it has no repository
  digest: built locally, never pulled from or pushed to a registry. An image whose inspection failed
  on the host has no digest either and counts as built locally; the collector's warning says so.
  The reasons say which rule decided ("own image: matches images.own registry.example/*", "own image:
  built locally (no repository digest)", "upstream image (not in images.own)").
- **`image-refresh`** (upstream): "Pull and recreate nginx:1.27 · …", one per repository and tag
  (Docker Hub's implicit `docker.io/library/` dropped, an untagged image is `:latest`). Whether the
  registry has a newer image is not checked yet (registries come with ROADMAP M5): the reason says
  so. A container pinned to a digest (`nginx@sha256:…`) gets "pin a newer one" instead: pulling
  brings the same image.
- **Pulling brought no fix** (since ROADMAP M3b PR 7b): when a target runs another image than when
  the open `image-refresh` last listed it (another repository digest, else image ID: the container
  was recreated from a newer pull, or a newer digest was pinned) and still has fixes pending, the
  registry's image has none yet. The target gets the line "recreated from another image, fixes
  still pending: digest sha256:2222… (was digest sha256:1111…)", kept while it runs that image,
  and the action says "fixed in Debian, but pulling brought no fix: its container was recreated
  from another image and still has fixes pending, so the registry's image has no fix yet: rebuild
  it on a freshly pulled base image, or wait for the upstream image" ("2 of 5 containers were …"
  when not all are). When every target is so, the title says it: "Rebuild nginx:1.27 or wait for
  upstream · …". A container recreated from the same image, or before the action listed it, says
  nothing: whether pulling would bring a fix is not known before ROADMAP M5.
- **`image-rebuild`** (own): "Rebuild registry.example/shop/api · …", one per repository, every tag
  together: the fix happens in the operator's pipeline (rebuild on a freshly pulled base image with
  the packages upgraded, then redeploy); Provenum sees the result in the next scan.
- **`image-rebuild` of variant `ubuntu-pro`** (since ROADMAP M3b PR 7b, decided 2026-12-21): a fix
  only Ubuntu Pro has (ESM) is in no public image, so pulling does not help. One action per image
  (keyed like its other action: upstream by repository and tag, own by repository) for the fixes
  only Ubuntu Pro has in its running containers, upstream images included, next to the image's
  `image-refresh` or `image-rebuild` for the public fixes:

  ```
  P0  Rebuild ubuntu:20.04 with Ubuntu Pro or on a newer base release · 2 containers on a
      closes 3 CVEs, 1 known exploited
      fix only in Ubuntu Pro (ESM), in no public image, so pulling does not help: build your own
        image from it with Ubuntu Pro attached while it builds (keep the token out of the image)
      or move to the base release Ubuntu 22.04 (standard security maintenance until 2027-06-01 per
        endoflife.date): 1 of 3 fixed in its standard archive, 1 without a fix there (none yet, or
        only in Ubuntu Pro; in CISA KEV: 1), 1 unknown (Canonical's data does not list it for 22.04
        under the same source package)
      or move to the base release Ubuntu 24.04 (…): 2 of 3 fixed in its standard archive, 1 without
        a fix there (none yet, or only in Ubuntu Pro)
  ```

  - An own image is told to be rebuilt with Ubuntu Pro attached while it builds; an upstream one to
    be built into an own image from it so.
  - **Newer base releases**: every LTS release of Canonical's data newer than the newest base
    release of the image's containers with standard security maintenance per fresh endoflife.date
    data, each with how many of the action's advisories its standard archive fixes ("N of M"),
    how many it lists without a fix there (none yet, or only in Ubuntu Pro, as `esm-apps` for
    universe), and how many Canonical's data does not list for it under the same source package:
    those are unknown, never "not affected" (Canonical leaves out both, decided 2026-12-20). Of
    those two, the ones in CISA KEV and on the watchlist are counted ("in CISA KEV: 1, on the
    watchlist: 1"); their IDs are evidence (ADR 0014): each finding's evidence says per newer
    release what its standard archive has (`newer_releases`; CLI `show ID --raw`: "newer
    releases"), e.g. "base release Ubuntu 22.04 (…): unknown: Canonical's data does not list it
    for 22.04 under curl". A package renamed in the newer release (`python3.8` → `python3.12`) is
    unknown so. When a
    release fixes at least one, the title adds "or on a newer base release". Without fresh
    endoflife.date data the releases are not named ("newer base releases not named: …"); without a
    newer release the action says so.
  - Targets list "curl (Ubuntu 20.04): 3 CVEs fixed only in Ubuntu Pro"; priority, progress and
    closing as below (a container built with Ubuntu Pro attached has the ESM version installed and
    counts as updated). What it leaves open: "… : no fix in Ubuntu yet" and "… : fixed in a public
    image (pull or rebuild it)"; the image's other action counts the fixes only Ubuntu Pro has as
    "… : fix only in Ubuntu Pro (in no public image: rebuild with Ubuntu Pro)".
- **Targets**: each container with its priority there and what the hosts report of its image (the
  repository digest, else the image ID: local image data), and the source packages with fixes
  ("openssl (Debian bookworm): 2 CVEs fixed", the three with the most, then "and 4 more source
  packages with fixes"). When the containers run more than one digest, a reason says so ("its
  containers run 2 digests of nginx:1.27 (local image data)").
- **Progress and closing**: a container counts as updated by what it runs, not by its tag: its
  packages are read from the running container, so pulling an image without recreating the
  container leaves the fix pending. A container with no fix pending is no target any more; the
  action closes when no target is left. Until then the effect shows the progress ("closes 2 CVEs ·
  2 of 5 containers updated": the image's running, assessed containers with no fix pending, of all
  of them), with a reason saying so; the image's running containers whose packages were not read
  or not matched are named apart ("1 running container of nginx:1.27 not assessed …: whether it
  needs it is unknown"), never counted as updated. A stopped container is no target.
- **Effect and not closed**: "closes N CVEs" counts the distinct advisories fixed in its containers.
  What stays open in them is counted per container, not by advisory (the container's page lists
  them): "12 advisories: no fix in Debian yet", "up to 12 advisories per container: …" when the
  containers differ, and "… : fix only in Ubuntu Pro (in no public image: rebuild with Ubuntu
  Pro)".
- **Priority** per container: CISA KEV P0 (P1 when the distribution rates it `unimportant` or
  `negligible`, as on hosts), on the watchlist at least P1, rated `unimportant` P3, otherwise P2.
  Which packages a container uses is not recorded, so nothing is lowered by use and an EPSS score
  is a reason only ("EPSS 0.62, no alert in a container (use not recorded)"): containers alert only
  by CISA KEV and the watchlist (decided 2026-12-15). P2 and P3 image actions are routine: `provenum
  actions --kind image-refresh,image-rebuild --priority all` lists them.
- Not for a stopped container (its findings stay in the search), an unconfirmed finding, or an
  archived host. The container list and page name a running container's image actions (API
  `containers[].actions`, most urgent first; two when it also has fixes only Ubuntu Pro has).

## Priority

| Priority | When |
|---|---|
| P0 (alert) | A vulnerability in CISA KEV, whether its package is in use or not (also when apt cannot install its fix yet: `apt-sources`) |
| P1 (alert) | On the operator's [watchlist](#watchlist) (in use or not, any Debian urgency); EPSS at least `alerts.epss_min` (default 0.5) on a package in use, holding a privileged program, or of unknown use; OS release support has ended; in CISA KEV, but Debian urgency `unimportant` (Ubuntu priority `negligible`) |
| P2 (routine) | Other fixable vulnerabilities, Debian urgency `high` included; OS release support ends within 90 days |
| P3 (routine) | Debian urgency `unimportant` or Ubuntu priority `negligible` (unless in KEV); P2 findings not in use (below); restarts and reboots no finding waits for |

In containers only CISA KEV and the watchlist make alerts; the rest is P2 (P3 when rated
`unimportant`), whatever the EPSS score: their use is not recorded ([images](#images-image-refresh-image-rebuild)).

On Ubuntu hosts, Ubuntu's priority stands where Debian's urgency does: `negligible` means what
`unimportant` means (no meaningful impact on Ubuntu's package), the others are reasons that do not
raise a finding on their own, as Debian's `high` does.

**EPSS** ([ADR 0015](adr/0015-inventory-first.md), decided 2026-12-13): 0.5 is the top 1 % of scored
CVEs. A score is a probability; together with "not in use" it is routine, so the class needs use
(a privileged program or unknown use counts as in use). `alerts.epss_min` in the server
configuration changes the threshold; 1 turns the class off ([server.md](server.md#configuration)).
Stale EPSS data raises nothing: the score is shown with "stale data: not used for the priority".
Debian urgency `high` is a reason, it does not raise a finding on its own: Debian assigns it to few
advisories and late.

An action has the highest priority of the findings it resolves. A restart or reboot that a fix
waits for has that fix's priority: a KEV fix not yet restarted is P0.

**Not in use.** A finding not in KEV goes down one level (P2 → P3) when the scan shows
that no running process (outside containers) has its packages loaded. Only one level: not in use
is not "not exploitable" — an attacker can start the program, and a cron job can run it after the
scan. It is never lowered:
- when it is on the watchlist (it stays P1);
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
- `EPSS 0.62 (2026-12-07), alert threshold 0.50; Debian urgency: medium (1 of 2 hosts)`
- `used by nginx.service, php-fpm8.2` (a unit, or the process name when the process runs outside
  a systemd unit; "other processes" for snapshots without process names)
- `not in use by a running process (P2 → P3)`
- for a P1 by EPSS without a running user: `privileged program /usr/bin/sudo (setuid, setgid or
  capabilities)` or `use unknown (procmaps failed)`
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
- `the running kernel is not from a Debian package` (compared with the newest installed image);
- `the package may be from another repository`: its installed version is offered only by another
  repository's lists, without a marker or a version newer than Debian's
  ([where.md](where.md#packages-not-from-debian)). Such a finding is not closed by a fix the
  package seems to have.

They create no actions: a false positive costs more trust than a missing finding (principle 2).
They are decided by the next match after the data allows it, for example when Debian determines
the status. Review them against the Debian Security Tracker (`provenum actions --unconfirmed
--json` has every advisory).
