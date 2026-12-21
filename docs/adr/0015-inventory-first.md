# ADR 0015: inventory first, alerts only for important vulnerabilities

- Status: accepted (2026-12-13), with the additions under "Decisions taken on acceptance"
- Date: 2026-12-13
- Amends: ARCHITECTURE §1 (goals), §5.4 (priority), §6 (levels and UI); ADR 0012 (milestone
  order); ADR 0014 (what levels 0 and 1 show and how it is measured)

## Context

Provenum is meant to answer two questions: **what runs where** (OS releases, packages, services,
containers and images), and **am I affected** when a vulnerability matters. A day like Log4Shell,
or a PHP flaw that is being exploited, needs the answer within minutes: on which hosts and in
which containers it runs, in which version, whether it is in use, and whether a fix exists and is
installed.

The product has drifted towards a scanner that lists every CVE:

- The realistic demo (2 hosts) shows 34 actions: 5 P0, 1 P1, 17 P2, 11 P3. The 28 actions below
  P1 are upgrades that one `apt upgrade` per host also installs (glibc, zlib, perl, apt, …).
- With 1,000 hosts and real package lists the queue holds 209 actions: 4 P0, 3 P1, 202 P2
  (`docs/benchmarks.md`, M3a acceptance).
- The snapshot host has 8,019 open findings. One action covers them, but the watchlist on the
  home screen counts 1,782 advisories without a fix in 116 packages, and the counts read like a
  scanner's.
- Inventory, which Provenum collects completely and correctly (M1, M2), has no view of its own.
  The UI has no assets page and no search, and the CLI answers per host only
  (`provenum hosts packages HOST`).

A CVE in rsync or vim matters to nobody day to day: the next `apt upgrade` fixes it. A CVE in
CISA KEV, or one the operator is asking about right now, needs an answer at once, and that answer
must be right. Debian's backports are the reason it is often not "upgrade to upstream 8.5.0".

Measured on the demo's 261 fixable findings (2026-12-13):

| Basis | Findings | Source packages (per host) |
|---|---|---|
| In CISA KEV | 7 | 5 (nginx, brotli ×2, php8.2, php8.4) |
| EPSS ≥ 0.1, not in KEV | 19 | 4; in use: 2 (nginx on both hosts) |
| EPSS ≥ 0.3, not in KEV | 8 | 4; in use: 2 |
| EPSS ≥ 0.5, not in KEV | 4 | 2 (php-cli, not running); in use: 0 |
| Debian urgency `high` | 0 | 0 (all 261: "not yet assigned") |

On FIRST's scale for the same day, EPSS 0.1 is the 96th percentile of all scored CVEs, 0.3 the
98th and 0.5 the 99th.

## Decision

### 1. Inventory is the core of the UI

A new view **Assets**, reachable from the home screen and the navigation:

- **Hosts:** name, OS release, its support status and end date (`supported`, `ending`, `ended`,
  `extended`, `unknown`, already computed per host), kernel running and newest installed, last
  scan, coverage, labels, and pending updates (count of packages).
- **Containers and images:** per image reference and digest: where it runs (host, container
  name, compose project and service), the base OS release from the container's own os-release and
  its support status, and package count.
- **Services:** systemd units and named processes (`processes[].command`) per host, with the
  owning package and its version.
- **Packages:** per host and per container, name, version and source package. Filterable,
  no CVE columns.

A host or container opens its detail: services, containers, packages, coverage per collector,
journal. This replaces the M4 items "Asset detail page" and "the pages … Assets".

### 2. "Where does it run?" search

One query over hosts and containers, in UI (search field in the header), CLI and API:

```sh
provenum where php                 # package, binary, source, image, unit or process name
provenum where openssl 3.0.15      # with version: installed version compared with it (< = >)
provenum where 'nginx:1.27*'       # image reference, tag pattern or digest
provenum where CVE-2024-4577       # affected or not, per host and container
```

API: `GET /api/v1/where?q=…` (scope `read`), the same answer as JSON for MCP (`where` tool, M6).

**Per match** the answer names: where (host, or host and container), what matched (package,
image, unit, process), the version, whether it is in use (by which unit or process; or "not in
use"; or "unknown" with the reason), and whether a fix is available.

**For a CVE** the answer is per host and container one of the following, never left blank:

| State | Meaning |
|---|---|
| affected, fix installable | the installed version is below the fixed version and apt offers it |
| affected, fix not installable | fixed version published, not in the host's package sources (with the cause) |
| affected, no fix yet | Debian lists the package as vulnerable without a fix |
| fixed | installed version ≥ fixed version. When the fix is a backport (Debian's fixed version is below the upstream fix), it says so: "fixed in 7.88.1-10+deb12u5 (Debian backport)" |
| fixed, restart needed | installed, but a running process still uses the old files |
| not affected per Debian | the tracker lists the release as not affected, or the package as not vulnerable |
| unconfirmed | as ADR 0010 (undetermined, `unimportant` but in KEV, …), with the reason |
| package not installed | none of the CVE's source packages is installed (summarised in one line) |
| version known, not confirmed by the distributor | software that is not a package (section 2a): its version comes from the image's metadata; whether that version is affected is not assessed by Debian's data |
| not from Debian | a package from another repository (PGDG, nginx.org, …): Debian's fixed versions do not apply to it, not assessed |
| unknown | no advisory data for the release, inventory failed or stale, container not assessed. **Never shown as "not affected"** (principle 8) |

Hosts that do not have the package are summarised in one line ("not installed on 812 hosts"), so
the answer stays short.

**Limits, stated in the answer and in the docs.** Provenum sees what the package manager
installed, images by reference and digest, processes by name, and the versions an image declares
in its metadata (section 2a). It does **not** see libraries copied into an application (a
`log4j-core-*.jar`): for those the search finds the image or the process by name only. An
inventory of the archives Java processes have open is proposed separately
([ADR 0016](0016-java-archive-inventory.md), decided after M4 step 2).

**Packages not from Debian.** Official images and many hosts install packages from other
repositories (PostgreSQL from PGDG, nginx from nginx.org, Docker from Docker's repository).
Their versions are not Debian's: comparing them with the tracker's fixed versions can say "fixed"
where Debian's data simply does not apply. Such a package gets the state "not from Debian, not
assessed" and no finding. On hosts the apt lists tell which repository offers the installed
version; in containers (lists usually deleted) known version markers of other repositories
(`pgdg`, `~bookworm`-style suffixes) are used, and a package whose origin cannot be told is
`unconfirmed`, never "fixed". This is required before container findings are shown, and applies
to hosts as well (today the matcher does not check the origin).

### 2a. Versions from image metadata

Software that an image builds from source or copies in (the official `php`, `node`, `python`,
`eclipse-temurin`, `golang`, `ruby`, `nginx`, `httpd`, `redis`, `postgres`, `tomcat` images)
usually declares its version in the image configuration:

- **Environment variables of the image** (not of the container): an allowlist of names such as
  `PHP_VERSION`, `NODE_VERSION`, `PYTHON_VERSION`, `JAVA_VERSION`, `GOLANG_VERSION`,
  `RUBY_VERSION`, `NGINX_VERSION`, `HTTPD_VERSION`, `REDIS_VERSION`, `PG_VERSION`,
  `TOMCAT_VERSION`, each mapped to a product name (`PHP_VERSION` → `php`). The list and the
  mapping are checked against the official images' Dockerfiles before implementing, and kept in
  one file with a test.
- **OCI labels**: `org.opencontainers.image.version` with `org.opencontainers.image.title` (or the
  repository name) as the product. It describes the image, which is often but not always the
  software inside, and is shown as "image version (label)".

Read from the image inspection the containers collector already makes (`GET /images/{id}/json`,
`Config.Env` and `Config.Labels`). **Only allowlisted variable names are kept**, values capped
and sanitised; no other variable of an image or container is stored or logged (environment
variables hold secrets; CLAUDE.md). The container's own environment is not read, so values set
at `docker run` are not seen. **Nothing is executed in a container** (no `exec`, no `php -v`):
the collector keeps using only the list and inspect endpoints.

`provenum where php` then shows, next to Debian's `php8.2` packages, the containers of image
`php:8.2-fpm` with "PHP 8.2.29 (image metadata) · version known, not confirmed by the
distributor". These versions also feed the operator's watchlist (`--image`, `--package php`) and
the Assets view, and are the basis for upstream EOL of images later (ROADMAP M5).

**Containers:** package and image search works on today's inventory. The CVE state in containers
needs container package matching (today in M3b); without it a container's state is "unknown:
container not assessed yet". Matching for Debian-based images moves forward (roadmap below).

### 3. Alerts only for important vulnerabilities

The home screen alerts only for findings in one of these classes. Everything else is routine
(section 4).

| Class | Rule | Priority |
|---|---|---|
| Known exploited | in CISA KEV, in use or not, fix or no fix | P0 (as today) |
| Known exploited, Debian says minor | in CISA KEV and Debian urgency `unimportant` | P1 with a fix; "to check" without (as ADR 0010) |
| Watched | a CVE, source or binary package, or image reference the operator put on the watchlist (below), with an open finding; a watched CVE also when only unconfirmed or unknown somewhere | P1, P0 if also in KEV |
| Very likely exploited and in use | EPSS ≥ **0.5** and the package is in use by a running process, or holds a privileged program, or its use is unknown (unknown is not absent) | P1 |
| OS support ended | `os-migration` (not a CVE, but the same urgency) | P1 (as today) |

**Thresholds, why these:**

- **EPSS 0.5** is the top 1 % of scored CVEs (99th percentile on 2026-12-13). On the demo it adds
  no alert beyond KEV; 0.1 would add nginx on both hosts with 9 findings, 0.3 the same nginx with
  2. The threshold is configurable (`alerts.epss_min`, default 0.5; 1.0 turns the class off).
  The EPSS date is shown with every such alert; stale EPSS data is named and the class is
  computed without it (no alert from stale scores).
- **Use is required for EPSS, not for KEV.** A KEV entry is exploited in the wild, and programs
  that do not run all the time (sudo, cron jobs) are exploited exactly when they start (ARCHITECTURE
  §5.4 stays). An EPSS score is a probability; together with "not in use" it is routine.
- **Debian urgency `high` no longer raises a finding on its own** (today: P1). Debian assigns it
  to few advisories and late: none of the demo's 261 findings had an urgency yet. It stays a
  reason at level 2 and part of the order within routine updates.
- **Watched** is the operator's own judgement and needs no threshold. It is the answer to "I just
  read about this CVE, tell me when and where it matters".

**The watchlist becomes the operator's list.** Today "watchlist" means advisories without a fix.
That list leaves the home screen (section 4) and is renamed **"No fix yet"** (`provenum actions
--no-fix`, `GET /api/v1/no-fix`). "Watchlist" then means what the operator watches:

```sh
provenum watchlist add CVE-2024-4577        # a CVE
provenum watchlist add --package php8.2     # a source or binary package (any version)
provenum watchlist add --image 'php:*'      # an image reference pattern
provenum watchlist list | remove ID
```

Stored on the server with who added it and when (audit log), shared by every user, scope `plan`
to change it (an AI agent may propose what to watch; nothing about it approves an operation).
`provenum watch` (M6, the terminal client) is a different command; the names are kept apart in
CLI help and docs.

Alerts are the class a later notification feature (ROADMAP, Later: webhooks, chat) sends.

### 4. Everything else is routine updates

Findings outside the alert classes become **routine updates**: no action per package, no CVE
counts at levels 0 and 1.

- **Level 0 (home):** one line for the fleet: "12 hosts have pending updates → apt upgrade",
  with how many of them also need a restart or reboot afterwards, and how many cannot update
  because of their package sources ("2 of them: package lists 9 days old").
- **Level 1:** one line per host: "web-03 · 41 packages pending · then restart nginx.service".
  When the package sources block the updates, the line says so first ("refresh package lists,
  then apt upgrade"); the `apt-sources` action exists only when an alert's fix waits for it.
- **Level 2 (host's routine detail):** the packages with installed and candidate version, which
  of them bring security fixes (per package, not per CVE), which restarts or reboot follow.
- **Level 3:** the advisories, as today.

"Pending updates" counts every installed package whose apt candidate is newer, not only those
with a security fix: that is what `apt upgrade` installs. Hosts whose candidates are unknown
(aptsources failed) are counted separately, never as "up to date".

Restarts and reboots that an alert's fix waits for stay actions with the alert's priority.
Others join the host's routine line ("then reboot").

**Home screen after this ADR:** alerts (KEV first, also KEV without a fix), the routine line,
inventory in numbers (hosts by OS release and support status, containers, images), coverage
gaps, feed freshness. No watchlist (in the old meaning), no advisory counts outside the alerts.

### 5. What stays

The matcher, the backport-aware Debian data, KEV, EPSS, finding states, priorities, reasons and
actions stay as they are: they are what makes the answers to important CVEs reliable, and the
search reads their results. Unconfirmed stays unconfirmed. ADR 0014 stays: levels 0 and 1 name no
single advisory, except the CVE the operator searched for or put on the watchlist (that ID is the
operator's input). P2 and P3 are still computed and order the routine detail; they no longer
appear as separate actions or counts at levels 0 and 1.

The measure of ADR 0014 becomes "open findings → alerts + hosts with routine updates"
(snapshot host today: 8,019 → 1 alert, 1 host with routine updates).

## Consequences

### Roadmap: new order

1. **M3a acceptance** finishes as planned (the user's re-check of three sample findings is
   pending). Unchanged.
2. **M4 step 2: inventory and alerts (this ADR)**, before the remaining M4 items, ADR 0013 step
   2b and M3b:
   1. Alert classes and routine updates: server, summary and queue API, CLI, home screen. "No
      fix yet" replaces the watchlist view; the home screen loses it.
   2. Operator watchlist (`provenum watchlist`, API, a "watch" button in the UI).
   3. Assets view with host and container detail (needs the router of M4).
   4. `where` search: API, CLI, UI search field; MCP tool with M6.
   5. Container package matching for Debian-based images (moved from M3b), so that the CVE
      search answers for containers, with packages not from Debian recognised (section 2), on
      hosts too. The container action kinds (`image-refresh`, `image-rebuild`) stay in M3b.
   6. Versions from image metadata (section 2a), in the search, the watchlist and the Assets view.

   Then the separate decision on an inventory of Java archives ([ADR 0016](0016-java-archive-inventory.md)).
3. The **remaining M4 items** (login details, frontend lint and tests, evidence panels, dark mode,
   keyboard navigation). The router comes before step 2.3.
4. **ADR 0013 step 2b**: before step 2.4 only if the search misses its response time without it;
   otherwise as planned after M4.
5. **M3b** (Ubuntu), then **v0.1**.

### Acceptance criteria

Replacing "a sample of any 25 findings" (M3b) and extending M4:

- **KEV cases (Debian, then Ubuntu):** a list prepared beforehand and independent of Provenum
  (KEV catalog × tracker × the test host's installed source packages) is shown completely as
  alerts, P0, and found by `provenum where CVE-…`; every KEV entry Debian rates `unimportant`
  appears as P1 or "to check", not as P0.
- **Backport cases:** at least 5 CVEs whose upstream fix is newer than the installed upstream
  version but which Debian (or Ubuntu) fixed by backport: `where` says "fixed (backport)" on
  every host that has the fix and "affected" on every host that does not. At least 3 "not affected
  per Debian" cases and 1 case without advisory data ("unknown", never "not affected").
- **Search response time:** p95 < 500 ms for package, version, image and CVE queries at 1,000
  hosts with real package lists and their containers (loadgen), on the reference VM, with server
  RSS < 500 MB (the ADR 0013 limit).
- **Image metadata:** on a test host with official `php`, `node` and `postgres` images,
  `provenum where php` (and `node`) shows each container with the version the image declares and
  "version known, not confirmed by the distributor"; the snapshot holds no environment variable
  outside the allowlist (tested with an image that sets a secret-looking variable); the collector
  calls no endpoint other than list and inspect (tested).
- **Packages not from Debian:** PGDG's `postgresql-*` in the `postgres` image and nginx.org's
  `nginx` in the `nginx` image are "not from Debian, not assessed", without findings.
- **Routine:** on a test host the pending updates equal `apt list --upgradable`; levels 0 and 1
  show no advisory counts outside alerts (UI, CLI, API JSON); the home screen shows no watchlist
  in the old meaning.
- **M4:** a new user answers "what do I do today?" **and "where does X run, am I affected?"**
  from the home screen in under a minute.

The M3a acceptance is not changed. M3b keeps its recall run (repeated for Ubuntu), the restart
case and the container action kinds; its hand-checked sample of 25 arbitrary findings is replaced
by the KEV and backport cases above.

### Other consequences

- ARCHITECTURE §1 gains the goal "answer where a package, image or CVE is present within seconds";
  §5.4 changes P1 (EPSS with use, Debian `high` only as a reason, watched items) and states the
  alert classes; §6 adds the search as an entry point that leads to levels 2 and 3, and the
  Assets view next to the home screen.
- `docs/actions.md`: the watchlist section becomes "No fix yet"; new sections for alerts and
  routine updates; `docs/where.md` for the search.
- Old snapshots and API clients: `GET /api/v1/watchlist` keeps its meaning for one release with a
  deprecation note pointing to `/api/v1/no-fix`, then returns the operator's watchlist.
- Notifications (Later) send alerts only.

### Not decided here

- An inventory of the Java archives that running processes have open (Log4Shell-style cases):
  [ADR 0016](0016-java-archive-inventory.md), proposed, decided after M4 step 2.
- Vulnerability data for software that is not a package (upstream advisories for PHP, Node.js,
  …): the search shows the version, but does not assess it.
- Upstream EOL data for software in images (ROADMAP M5).
- Whether "pending updates" should distinguish security updates at level 0 ("12 hosts, 9 with
  security fixes"). Proposed: no, to keep level 0 to one line; level 2 says it per package.

## Decisions taken on acceptance (2026-12-13)

- Thresholds as proposed: KEV P0; the operator's watchlist P1; EPSS ≥ 0.5 on packages in use,
  including privileged programs and unknown use, P1, configurable; Debian urgency `high` alone
  no longer raises a finding to P1.
- Container package matching for Debian-based images moves into M4 step 2.
- Added to M4 step 2: versions of software that is not a package, from image metadata (section
  2a), shown as "version known, not confirmed by the distributor"; nothing is executed in a
  container.
- Next separate decision, after M4 step 2: an inventory of the `.jar` files Java processes have
  open (ADR 0016, proposal with effort and limits).
- Added while writing the acceptance: packages not from Debian are recognised and not assessed
  with Debian's data (section 2), for containers and hosts. Confirmed by the user on 2026-12-13:
  state "not from Debian, not assessed"; an origin that cannot be told is `unconfirmed`, never
  "fixed". The inventory and `provenum where` show version and origin of such packages
  ("php8.2 8.2.29-1+0~20250703.61 from packages.sury.org"), since PHP from packages.sury.org is
  the most common case on Debian. The origin is read from the repository's `Release` file
  (`Origin`, `Label`) and checked against the live repositories when implementing; source URIs are
  still never reported (they can carry credentials, `docs/collect.md`), so the name shown is the
  repository's own, which may differ from the host name in the example.
- Decided by the user on 2026-12-14, after step 2.2: the watchlist works with **source packages**
  by default. A package entry is a source package with all its binary packages, so one entry holds
  across releases (`libssl3` on bookworm, `libssl3t64` on trixie); the UI's "Watch" button watches
  the source; a binary name given to the CLI or API is turned into its source with a note
  ("libssl3 → watching source openssl"). Only an explicit option (`--binary`, kind `binary`) watches
  a single binary package. Entries of step 2.2 that named only a binary package became binary
  entries (migration 0026), so they match what they matched.
- Decided by the user on 2026-12-14, the question for every further change: **"Does this help to
  know what runs where, or to act quickly on an important vulnerability?"** If not, it goes into
  the ROADMAP for later. Following it, the `where` search (step 2.4) comes before the rest of the
  assets view (step 2.3): it is what the emergency drill of the step 2 acceptance rests on.
- Refined when implementing step 2.5 (2026-12-15), within the decision above: the **version**
  decides that a package is not from Debian (the marker of another repository, such as `pgdg`,
  `debsuryorg` or a `~bookworm` suffix, or a source version newer than Debian's newest in the
  release, which the tracker export names per source and release), never the apt lists alone. A
  company mirror of Debian may publish its own `Origin`; taking that as "not from Debian" would hide
  every finding of its hosts. The lists name the repository, and make the origin one that **cannot
  be told** (`unconfirmed`, never "fixed") when only another repository's lists offer the installed
  version and the version tells nothing. A list holding a version of at least a quarter of the
  installed packages (and of 20) counts as the distribution's. The live repositories checked, and
  the rules, are in `internal/server/match/origin.go` and [where.md](../where.md#packages-not-from-debian).
- Added by the user on 2026-12-15, before merging the hosts part of step 2.5: Debian's backports
  (`~bpo…`) are not "not from Debian" but an origin of their own, **"Debian backports (no security
  support)"**, also not assessed, named so in the search, the answer line and the package list. And
  a version newer than the tracker's newest stays Debian's when a Debian list of the host offers
  exactly that version (the tracker can lag behind `bookworm-security`).
- Added by the user on 2026-12-15, with container package matching (step 2.5): a container's fix
  is "**affected, fixed in Debian: pull or rebuild the image**" (whether a newer image exists is
  not known before M5). And until the image actions of M3b, a **running container** with an open
  finding in CISA KEV (P0) or on the watchlist (P1) is a **container alert** on the summary and in
  the queue, one per container ("Pull or rebuild image nginx:1.27 · web-01"), with a link to the
  search for its evidence. It is not an action (no plan, no approval); the alerts count it, so
  the start page's headline says "N urgent **alerts** today" (alert being the start page's term
  since this ADR), not "urgent actions".
- Refined when implementing watched images (step 2.5, 2026-12-15), within the decision above: an
  **image entry** matches containers by the search's rules (one implementation for both): a name
  is the repository's last path element in any registry and with any tag (`nginx` matches
  `ghcr.io/org/nginx:2`), a reference or tag pattern ignores Docker Hub's implicit
  `docker.io/library/` (`php:*`), a digest matches the image ID or a repository digest. It watches
  **every open finding** in such a container, so a running one is a P1 container alert (P0 with a
  KEV finding). CVE and package entries match in containers too. The watchlist counts per entry the
  running containers by state (fixed in Debian, no fix yet, unconfirmed) next to the hosts; stopped
  containers are counted apart and make no alert; for an image entry its containers not assessed
  are named with why, and "no running container of this image" is said, never "no finding".
- Decided by the user on 2026-12-21, for the image actions of ROADMAP M3b PR 7: they **replace
  the container alerts** for what an image fixes. A running container's open, confirmed findings
  that its distribution fixed make one action per image across hosts, its targets the containers:
  `image-refresh:<repository>:<tag>` for an upstream image ("Pull and recreate nginx:1.27 · 4
  containers on 3 hosts"), `image-rebuild:<repository>` for an own one, every tag together. An
  image is **own** when its reference matches `images.own` in the server configuration (the
  watchlist's image syntax) **or it has no repository digest** (built locally). The alert classes
  stay: CISA KEV P0, the watchlist at least P1; the rest is P2 (P3 when the distribution rates it
  unimportant), and an EPSS score stays a reason in containers, since their use is not recorded
  (as decided on 2026-12-15). Container alerts remain only for findings in CISA KEV or on the
  watchlist that **no image fixes** ("Mitigate in image …": no fix in the distribution, or only
  in Ubuntu Pro), the containers' counterpart of the hosts' known exploited vulnerabilities without
  a fix. Fixes only Ubuntu Pro has get **one** `image-rebuild` action of variant `ubuntu-pro`
  ("rebuild with Ubuntu Pro attached, or move to a newer base release", naming the newer releases
  with standard support whose archive has the fixes), for upstream images too; it is PR 7b, after
  the image actions themselves (PR 7a).
- Refined when implementing PR 7a (2026-12-21), within the decision above: a KEV advisory the
  distribution rates unimportant is P1 in a container with a fix, as on hosts (the container alert
  had none: there it means no fix). What an image action leaves open is counted **per container**,
  not by distinct advisory ("up to 12 advisories per container: no fix in Debian yet"): keeping
  every container's advisories without a fix in memory measured 170 MiB at the internal target of
  5,000 containers, counting them 51 MiB ([benchmarks.md](../benchmarks.md#image-actions-development-machine-not-a-reference)).
  The container's page lists them. Whether the registry has a newer image is not checked before
  ROADMAP M5; the action names the digests the hosts report. A container counts as updated by
  what runs, not by its tag: its packages are read from the running container, so a pulled image
  whose container was not recreated still has the fix pending. An image action closes when none of
  its containers has a fix pending; until then its effect shows the progress ("2 of 5 containers
  updated", the image's running containers with no fix pending among all its assessed ones), and
  the image's running containers whose packages were not read or not matched are named as not
  assessed, never as updated (principle 8). A stopped container is no target.
- Decided by the user on 2026-12-21, for PR 7b: the `ubuntu-pro` image action **replaces the
  container alert** for fixes only Ubuntu Pro has, as the image actions of PR 7a did for public
  fixes; "Mitigate in image …" remains only for advisories without a fix in the distribution. And
  for each newer release the action names, what its standard archive does not fix is **split in
  two**: listed there without a fix (none yet, or only in Ubuntu Pro there), and not listed under
  the same source package, which is unknown (absent is not "not affected", as decided on
  2026-12-20). Refined when implementing it, within these decisions: the newer releases are the
  LTS releases of Canonical's data newer than the newest base release of the image's containers
  with standard security maintenance per fresh endoflife.date data (none named without it); the
  action is keyed like the image's other action (`image-rebuild:ubuntu-pro:<repo>[:<tag>]`); and
  an `image-refresh` says that **pulling brought no fix** ("rebuild it on a freshly pulled base
  image, or wait for the upstream image") once a target runs another image than when the open
  action last listed it (its digest line) and still has fixes pending, kept in the target's detail
  while it runs that image. That needs no new state: the stored action is the memory.
- Decided by the user on 2026-12-21, reviewing PR 7b: of what a newer release does not fix (both
  parts), those in CISA KEV and on the watchlist are **counted** in the action's reasons ("in
  CISA KEV: 1, on the watchlist: 1"), and their **IDs are evidence**: each finding's evidence
  says what each newer release's standard archive has. ADR 0014 stays as it is (no advisory ID at
  levels 0 to 2).
- Refined when implementing versions from image metadata (step 2.6, 2026-12-16), within section
  2a: the allowlist checked against the official Dockerfiles is `PHP_VERSION`, `NODE_VERSION`,
  `JAVA_VERSION`, `PYTHON_VERSION`, `TOMCAT_VERSION`, `NGINX_VERSION`, `PG_VERSION`,
  `MARIADB_VERSION`, `MYSQL_VERSION`, `REDIS_VERSION` and `HTTPD_VERSION` (added by the user:
  Tomcat and the common server images; `GOLANG_VERSION` and `RUBY_VERSION` are left for later,
  ROADMAP). The variables live in the snapshot model (`model.ImageVersionEnv`), the collector
  drops every other entry while decoding, and the server maps them to products (one test keeps
  both in step). The OCI version label counts only when the image's title or reference name is
  the repository name: labels are inherited, and `ubuntu` sets a version without a title. When
  the container's package list holds the software, the package is shown instead. The user added
  **version ranges** to the search (`provenum where php '<8.3.11'`, `'>=8.1,<8.3.11'`): packages
  compare by Debian's rules, declared versions by upstream's (pre-releases before their release,
  Java's build number only when searched, Java 8's `8u432` forms), and each host and container is
  in the range, outside it, or "version not known", never counted as outside. A declared version
  makes no finding, so it does not feed the watchlist yet: a package entry for software that is
  only declared (`php` in the php image) saying so is in the ROADMAP.
