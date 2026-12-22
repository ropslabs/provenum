# Provenum — Roadmap

Work top to bottom. A milestone is done only when all its acceptance criteria are met.
Tick checkboxes as items land. Scope changes go through an ADR.

First public release (v0.1) = inventory + correct findings + actions + a minimal web UI,
so users immediately see *why* Provenum is worth running next to their existing tools.

**Order (decided 2026-12-21):**

1. **v0.1:** the scope in the section "v0.1 release" (cut on 2026-12-21), supported and tested
   on linux/amd64 only, then the release.
   After v0.1, before v0.2: the Ansible inventory import in the web UI (requested 2026-12-22), in
   the section "After v0.1" below.
2. **v0.2:** the inventory of Java archives as the main topic
   ([ADR 0016](adr/0016-java-archive-inventory.md)).
3. Then Alpine containers ([ADR 0018](adr/0018-alpine-containers.md)).
4. Then the exposure signal within alerts ([ADR 0017](adr/0017-exposure-signal.md)).

---

## M0–M3 (accepted; details in [roadmap-archive.md](roadmap-archive.md))

- M0 — Repository bootstrap: accepted 2026-12-02 ([archive](roadmap-archive.md#m0--repository-bootstrap))
- M1 — Collectors: accepted 2026-12-03 ([archive](roadmap-archive.md#m1--collectors-provenum-collect-local-no-server))
- M2 — Server, auth, agentless collection, ingest, journal: accepted 2026-12-06; arm64 moved to v0.1 ([archive](roadmap-archive.md#m2--server-auth-agentless-collection-ingest-journal))
- M3a — Feeds, matching, actions (Debian): accepted 2026-12-13; its open items continue in M3b and under "Later", its deferred points in v0.1 ([archive](roadmap-archive.md#m3--feeds-matching-actions-hosts-and-containers))

---

## M4 — Minimal web UI (Debian first, ADR 0012)

Started on 2026-12-10, before the M3a acceptance on the VMs ([ADR 0012](adr/0012-web-ui-before-ubuntu.md),
amendment). The first visible stage comes first; everything else follows it.

Since 2026-12-13 ([ADR 0015](adr/0015-inventory-first.md), accepted): inventory first, alerts only
for important vulnerabilities, "where does it run?" search. Order: step 1, the items "after step 1"
already done, then **step 2**, then the remaining M4 items (the router before step 2.3). Within
step 2, the `where` search (2.4) comes before the assets view (2.3) (decided 2026-12-14).

**Next, in this order (decided 2026-12-19):**
1. The two drill findings in the v0.1 section, one PR each:
   a) ~~assets: "unknown: package lists N days old" instead of "up to date" when the package lists
      are stale~~ (done 2026-12-19);
   b) ~~the answer line "No action needed" only for the hosts it covers, never while hosts are
      unknown or images are not assessed~~ (done 2026-12-19);
2. ~~Then 2.3 (pending updates for non-Debian hosts)~~ (done 2026-12-19).

Why: both findings show something wrong, which weighs more than a missing feature.

**M3b starts now (decided 2026-12-19).** The acceptance of M4 step 2 on the VMs is deliberately
deferred to the test before v0.1; the open M4 items below stay in M4.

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
- [x] 2.3 Assets view: hosts (OS release, support status and end, kernel, last scan, coverage, pending updates), containers and images (where, base OS and its support), services, packages; host and container detail, with the host's routine updates at level 2 (ADR 0015, section 4: each pending package with installed and candidate version, whether it brings a security fix, the restarts and reboot that follow; `match.PendingUpdates` computes the list from the latest snapshot) *Hosts done 2026-12-14 ([assets.md](assets.md)): `/assets` lists the hosts (OS support and end, kernel and reboot, last scan, coverage, pending updates, open actions, containers and services), `/assets/hosts/{name}` is one host with its gaps, open actions, pending updates at level 2 (`GET /api/v1/hosts/{name}/updates`, `provenum hosts updates`: installed and candidate version, the advisories each upgrade closes with KEV, restarts and reboot; as the matcher counts them on the demo: 35 and 41, the counts that equalled `apt list --upgradable` in 2.1), containers, services, packages and collectors; "—" where nothing was collected, never zero. Containers and images done 2026-12-15 ([assets.md](assets.md#containers-and-images-assetscontainers)): `/assets/containers` (`GET /api/v1/containers`, `provenum containers`) lists the containers of the active hosts by image (reference and ID): where (host, compose), base OS from the container's os-release with its support (as a host's from endoflife.date; ELTS not checked in containers: unknown), packages and those not from the distribution by origin, open findings (fixed in Debian, unconfirmed; "not assessed" with why), the container alert; `/assets/hosts/{host}/containers/{name}` (`GET /api/v1/hosts/{name}/containers/{container}`, `provenum containers show`) is one container with its open findings per source package and its packages; the container alerts on the overview link there. Still to do: pending updates in the host list for non-Debian hosts (the matcher computes them for Debian only; the host page has them); for hosts without apt the cause of outdated package lists (`lists_outdated`, "apt lists N days old") must come from the host's package manager, not a fixed "apt lists" (decided 2026-12-19)* *Done 2026-12-19 ([assets.md](assets.md)): the matcher counts the pending updates of every host with dpkg and apt before it checks for advisory data, so an Ubuntu host has them in the host list, with "unknown: apt lists N days old" (noble-security is its security suite, as bookworm-security is Debian's). Such a host still gets no routine line ([actions.md](actions.md#routine-updates)): without advisory data nothing tells routine from urgent. "apt lists" can only come from apt: hosts without dpkg and apt have no package inventory yet ("—"), so the cause from another package manager comes with its collector (RHEL family, Alpine under "Later"). Not counted: Ubuntu's phased updates, which `apt upgrade` holds back and `apt list --upgradable` lists (follow-up below)*
- [x] 2.4 `where` search: `GET /api/v1/where`, `provenum where`, search field in the UI; per host and container one explicit state (ADR 0015, section 2), never blank; `docs/where.md` *Done 2026-12-14 ([where.md](where.md)): package (binary, source, or the name followed by a version: `php` finds php8.2), unit, process, image (reference, tag pattern, digest) and CVE; packages grouped per host or container and source, with version (compared with a searched version), use (procmaps, recorded by the matcher in `package_users`, migration 0027) and the source's open advisories. A CVE gets per host and container one of the ADR's states, "fixed" saying "Debian backport to bookworm" for a `+debNuM`/`~debNuM` fix; hosts without Debian data, never scanned or with an outdated package list are named as unknown, never counted as not installed; the limits are part of every answer. UI: search field in the header, the result under `/?where=…` until the router. Demo: `where CVE-2023-44487` gives nginx "affected, fix installable" on bookworm, "fixed" on trixie, nghttp2 "fixed (Debian backport to bookworm)", the Ubuntu host unknown; 11 ms. Not yet measured: p95 at 1,000 hosts (step 2 acceptance, on the reference VM). Still to come in 2.5: "not from Debian" and container findings; in 2.6 image metadata versions. Added 2026-12-14: a CVE search answers "do I have to act?" in one line under the CVE ("Action needed on 2 hosts: fix installable · fixed on 1 · unknown on 1"; each host and container counted once with its most urgent state; unknown and unconfirmed always named on their own, never as no action needed), and a match's "fix installable for N" (or its state) links to the open action that does it (upgrade, package sources, restart, reboot), in the UI under `/?action=…` until the router. Changed 2026-12-14: no fix yet counts as action needed ("mitigate (no fix yet)") only when the CVE is in CISA KEV or the finding is watched; otherwise it is its own amber "no fix yet on N hosts", neither action needed nor not, so old unimportant CVEs do not turn red*
- [x] 2.5 Container package matching for Debian-based images (moved from M3b; watched images (2.2) then get their findings), and packages not from Debian (PGDG, nginx.org, packages.sury.org, …) recognised and not assessed with Debian's data, on hosts and in containers: state "not from Debian, not assessed", an origin that cannot be told `unconfirmed`, never "fixed"; the inventory and `provenum where` show version and origin ("php8.2 8.2.x from packages.sury.org") *Packages not from Debian done for hosts 2026-12-15 ([where.md](where.md#packages-not-from-debian)): the version decides (marker of another repository, or newer than Debian's newest in the release, from the tracker's repository versions, migration 0028); the apt lists name the repository (`Origin` of the Release file) and make an origin that cannot be told `unconfirmed`; a list holding a quarter of the installed packages counts as the distribution's (a mirror with its own Origin). Debian's backports (`~bpo`) are an origin of their own, "Debian backports (no security support)", not assessed; a version newer than the tracker's newest stays Debian's when a Debian list of the host offers it. No finding for such packages, an open one closes with the repository as the reason; `provenum where` and the UI show "from nginx", a CVE "not from Debian (not assessed)", the host's package list the origin. Container package matching done 2026-12-15 ([where.md](where.md#containers)): Debian containers matched with their own release (os-release codename, migration 0029), in their own scope; a fix is "fixed in Debian: pull or rebuild the image", no action until M3b; origin by version only; a container not assessed keeps its findings, one that is gone closes them. Container alerts done 2026-12-15 ([actions.md](actions.md#container-alerts)): until the image actions of M3b, a running container with a finding in CISA KEV (P0) or on the watchlist (P1) is an alert on the summary and in the queue, "Pull or rebuild image nginx:1.27 · web-01", with a link to the search. Watched images done 2026-12-15 ([actions.md](actions.md#watchlist)): an image entry matches containers by the search's rules (shared `imageref` package: name in any registry, reference or tag pattern, digest) and watches every open finding in them, a P1 container alert for a running one; CVE and package entries match in containers too; the watchlist status counts running containers by state next to the hosts, stopped ones apart (no alert), and an image's containers not assessed with why; the CVE search's "mitigate" honours image entries*
- [x] 2.6 Versions from image metadata: allowlisted environment variables of the image (`PHP_VERSION`, `NODE_VERSION`, `JAVA_VERSION`, …, checked against the official Dockerfiles) and `org.opencontainers.image.version`, from the existing image inspection; nothing else of the environment stored or logged, nothing executed in a container; "version known, not confirmed by the distributor" *Done 2026-12-16 ([where.md](where.md#versions-an-image-declares), ADR 0015 refinement): the collector keeps from the image inspection only `PHP_VERSION`, `NODE_VERSION`, `JAVA_VERSION`, `PYTHON_VERSION`, `TOMCAT_VERSION`, `NGINX_VERSION`, `PG_VERSION`, `MARIADB_VERSION`, `MYSQL_VERSION`, `REDIS_VERSION`, `HTTPD_VERSION` (checked against all 536 Dockerfiles of the official images' library files, values in `testdata/imagemeta`) and the OCI version, title and reference name (`containers[].image_meta`, migration 0030); the rest is skipped while decoding (tested with a secret in recorded engine responses, and that only list and inspect endpoints are called). `where php` shows each container's declared PHP ("declared by the image (PHP_VERSION), not confirmed by the distributor"), searched by aliases (`nodejs`, `openjdk`, `postgres`); the OCI label only when the title or reference name is the repository name (labels are inherited: ubuntu's 24.04); a container whose packages hold the software keeps the package. Added by the user: **version ranges** (`where php '<8.3.11'`, `'>=8.1,<8.3.11'`), packages by Debian's rules, declared versions by upstream's (pre-releases, Java's `jdk-21.0.5+11`, `jdk8u432-b06`, `1.8.0_432`), with a line "In range on 1 host and 2 containers · version not known on 1 container"; also in the container list and page ("declares php 8.3.37"). Demo: `php:8.3.37-apache` and `node:22.24.0-bookworm-slim` on demo-docker*

**Step 2 acceptance (ADR 0015):** KEV cases: an independently prepared list (KEV × tracker × installed sources) shown completely as P0 alerts and found by `provenum where CVE-…`, KEV entries Debian rates `unimportant` as P1 or "to check". Backport cases: at least 5 CVEs fixed by a Debian backport answered "fixed (backport)" where installed and "affected" where not; at least 3 "not affected per Debian" and 1 "unknown". Search p95 < 500 ms for package, version, image and CVE queries at 1,000 hosts with real package lists and their containers, server RSS < 500 MB, on the reference VM. Image metadata: `where php`/`where node` show official images with their declared version; no environment variable outside the allowlist in the snapshot; only list and inspect endpoints called. PGDG and nginx.org packages "not from Debian, not assessed". Routine: pending updates equal `apt list --upgradable`; no advisory counts outside alerts at levels 0 and 1 (UI, CLI, JSON).

*Acceptance run 2026-12-16 (`tools/testvm/hetzner/ACCEPTANCE.md`, "M4 step 2 acceptance run"; numbers in [benchmarks.md](benchmarks.md#m4-step-2-acceptance-search-at-1000-hosts-reference-test-vm)): every item above met, after three fixes found by the run (#100 backports as apt candidates, #101 KEV entries Debian rates unimportant in the search, #102 name searches 8.5 s at 1,000 hosts). * *Emergency drill repeated on the VMs 2026-12-17, met: three CVEs answered in the real browser, right, 0 false statements; times estimated (no T0), see ACCEPTANCE.md "Run 2026-12-17". With it every item of the step 2 acceptance is met; ticking it off is the user's decision.**Open: the emergency drill**, to be repeated on the VMs in a real browser: the web UI did not open on the VM (Ed25519 certificate), and the user's first pass on the local demo (under 2 minutes per CVE) found three issues to fix first: kernel CVEs counting `linux-libc-dev` in containers, the colours of the CVE answer (red only for action needed, RUNNING badge), and the versions images declare missing on the CVE page.*

**After step 1:**

- [x] Short action titles at level 1, in API, CLI and UI *2026-12-12: the title says what and where ("Upgrade openssl · 3 Debian bookworm hosts", "Refresh package lists · demo-debian13"), the new field `effect` what it achieves ("closes 3 CVEs, 1 known exploited", "23 fixes waiting"; migration 0023); `provenum actions` shows title, effect, hosts and impact, the reasons are level 2 (`show`)*
- [x] "Why this priority" (level 2) lists only what decides the priority *2026-12-12: the bases (KEV, EPSS, Debian urgency), "used by …" and "not in use … (P2 → P3)" when that lowered it; "… not lowered" and "KEV: stays P0" are evidence only (level 3). What a package upgrade leaves open is the new field `not_closed` ("10 CVEs: no fix in Debian yet", migration 0024), shown as "Not closed by this action"*
- [x] Coverage gaps at level 0 in short, plain words, the technical details in the host detail *2026-12-12: every gap has a short form and a detail (`store.Gap`; gaps stored as plain strings are still read); the summary, `provenum actions --summary` and the UI show the short forms ("Usage data incomplete, collector needs root"), `GET /api/v1/hosts/{name}` and `provenum hosts show` both*

- [ ] Login details: login rate limit, session expiry and list, password change
- [x] Router for the level 2 and 3 pages (TanStack Router or React Router, ADR 0003), with links that can be shared *Done 2026-12-14 (ADR 0003, amendment): `web/src/router.tsx` on the History API instead of a library, no new dependency; pages `/`, `/where?q=…`, `/actions/{id}`, links are `<a href>` (new tab, sharing), the way back to the page a page was opened from (only a path on this site, checked by `safePath`, tested with `node:test` in `make test`); build files moved to `/static/` so the Assets view can use `/assets/…`; `/?where=` and `/?action=` links redirected*
- [ ] Frontend checks beyond `tsc`: lint (ESLint or Biome) and component tests, in `make check` and CI
- [ ] Seen on the M3a snapshot host (2026-12-13), first look at the UI with a real host: (a) "used by" in `provenum actions show` lists every unit (22 there); cap it as the UI does ("and 18 more"). (b) An action over many packages (refresh package lists) says "in CISA KEV since 2023-10-10" without naming the package; name it at level 2. (c) moved to the item below
- [x] The routine line names the scan's own processes as restarts (seen 2026-12-13 on the demo: "then restart nginx, sshd, sudo" on demo-debian12, "sshd-session" on demo-debian13): `sudo` and the SSH session that run `provenum-collect` map libraries of packages that upgrade. Leave the collector's own process and its ancestors out of procmaps' usage (they end with the scan); `sshd` itself stays *Done 2026-12-13 (`docs/collect.md`): procmaps leaves out the collector and its ancestors started at most 10 minutes before it, never PID 1 (the start time decides: where sshd is PID 1, the session's sshd-session is a child of PID 1). On the demo afterwards: "then restart nginx, sshd" on both hosts*
- [x] Kernel CVEs in the search only against the running host kernel (found in the M4 step 2 drill on the demo, 2026-12-16: `linux-libc-dev` in containers counted as "fixed" and the answer said "No action needed"; hosts without a kernel package were "not installed") *Done 2026-12-16 ([where.md](where.md#a-cve)): the match state records the running kernel (migration 0031: source, version, build known, image package, or why it cannot be assessed); the search answers a kernel CVE from it and the kernel findings only; `linux-libc-dev`, images that do not run and kernel packages in containers say nothing; a host whose kernel cannot be assessed is unknown with the reason, never "not installed"*
- [x] CVE answer in the web UI: red only for action needed (found in the M4 step 2 drill on the demo, 2026-12-16) *Done 2026-12-16 ([where.md](where.md#a-cve)): "Affected and running" (a running process uses it, use unknown, or restart/reboot needed) as a card highlighted in red on top, "Affected, not running" in orange below, the rest per host without red; a RUNNING badge on every match a running process uses; version ranges in blue and CISA KEV in the header no longer red*
- [x] CVE page: the versions images declare for the CVE's software ("PHP declared in images"), so that no second search is needed (found in the M4 step 2 drill on the demo, 2026-12-16) *Done 2026-12-16 ([where.md](where.md#versions-an-image-declares)): a product belongs to a CVE when one of its names names one of the CVE's Debian sources by the rules of a name search; API field `declared`, a section in the CLI and a card in the UI; not assessed, and the answer counts them on their own ("declared by images (not assessed) on N containers"), never as no action needed*
- [ ] Search with a non-version second word (drill 2026-12-17): "Apache Tomcat" and "CVSS 9.1" end with "… is not a version". Text pasted from advisories must not fail: search the last known word as a name, or offer "Did you mean: tomcat?"
- [ ] Note under range searches (text only, drill 2026-12-17): ranges know no release branches (8.2.36 is "< 8.3.37" but fixed); for a CVE, search the CVE
- [ ] Linked action in a match: say where its priority comes from (drill 2026-12-17: the PHP match showed "P0 · Refresh package lists", the P0 came from the kernel's KEV entry), e.g. "P0 (from CVE-2026-52910, CISA KEV)"
- [ ] Level 2 action detail: targets, what runs there, restart/downtime needed *First version 2026-12-10 below the queue, since 2026-12-12 next to it: reasons, impact, per host OS, installed and fixed versions (or what the action does there) and what uses the packages. Missing: downtime per host (the design's "Downtime" column), which needs the server to say per target what restarts or reboots*
- [x] A long queue keeps the selected action in view *Seen 2026-12-12 on the realistic demo: with 34 actions the level 2 panel was about 3,500 px below the top. Done 2026-12-12: P0 and P1 always shown, P2 and P3 folded behind one row ("28 planned actions · show") while anything is more urgent; from 1280 px the level 2 panel is next to the queue and stays in view while it scrolls, below it on narrower screens; attention, coverage gaps, watchlist and feed freshness in one row below the counts, the data sources at the bottom*
- [x] "Affected services" names the process when there is no unit *Seen 2026-12-12: on hosts without systemd (the demo containers) procmaps reported nginx as "other processes". Done 2026-12-12: procmaps groups other processes by process name (`command`, up to 32 names)*
- [ ] The pages Actions, Assets, Journal and Feeds: the navigation shows them, not yet clickable
- [ ] "Plan this action" (with M6) and "Show evidence" (level 3, under "Later"): shown, not yet clickable; the panel names the CLI command instead
- [ ] Data sources credited in the UI wherever their data is shown, and on an about/feeds page *2026-12-10: credited under feed freshness on the overview; since 2026-12-12 in full at the bottom of the overview; since 2026-12-20 (M3b PR 4) at the bottom of every page, Canonical's data included; an about/feeds page is still to do*: Debian Security Tracker, CISA KEV, FIRST EPSS, endoflife.date (as in `provenum feeds` and `docs/feeds.md`)
- [ ] Asset detail page (host → units/containers → components, coverage per collector)
- [ ] Dark mode (the first stage follows the light design only), keyboard navigation, responsive
- [ ] Ecosystems, states, reasons and data source credits come from the API, not fixed Debian cases, so that M3b adds Ubuntu without rework (ADR 0012)
- [ ] Watchlist and declared versions (from step 2.6, 2026-12-16): a package entry for software that runs only as a version an image declares (`php` in the php image) says so ("declared in 2 running containers, not assessed") instead of counting nothing; more version variables after checking the official Dockerfiles (`GOLANG_VERSION`, `RUBY_VERSION`, Bitnami's `APP_VERSION`)
- [ ] Seen in the M4 step 2 acceptance (2026-12-16), not blocking it: (a) *done 2026-12-19 (v0.1 item "Pending updates never up to date with stale package lists")* `provenum hosts updates` and the UI's pending updates say "up to date" for a host whose apt lists are 198 days old (the M3a snapshot host); the routine line already says "refresh package lists, then apt upgrade" (`routine[].sources`), so the per-host list should say the same instead of "up to date" (principle 8). (b) A unit whose `ExecStart` is a trivial binary is shown "from package coreutils" (`postgresql.service`, `ExecStart=/bin/true`); the collector already reports the unit file's package (`unit_file_package`, postgresql-common), which the server does not store yet. (c) Under a CVE the second line ("8 matches on 4 hosts · not installed on 0 hosts · unknown on 0") counts the inventory and says "unknown on 0" while the answer line above names an unknown host (no data for Ubuntu): name it "inventory unknown" or drop it under a CVE. (d) The P0 "Refresh package lists" reasons list KEV dates without saying what they belong to ("in CISA KEV since 2023-10-10"): name the source package with each.

**Acceptance:** met on Debian hosts. A new user answers "what do I do today and why?" from the home screen without clicking, and "where does X run, am I affected?" from the search in under a minute (ADR 0015); install-to-first-action in < 15 minutes following the README on a fresh Debian 12 VM, **without installing anything on the scanned hosts** (SSH temporary mode).

---

## M3b — Ubuntu (after M4, ADR 0012)

**PRs, in this order (decided 2026-12-19):**
1. Ubuntu advisory data: Canonical's OSV feed, nothing matched yet.
2. Ubuntu matcher for hosts. Hosts with Ubuntu Pro already active (ESM sources configured, e.g.
   `esm-infra`, `esm-apps`) get no `enable-esm`. Hosts running a FIPS, Realtime or NVIDIA BlueField
   kernel (ecosystems the feed does not import) get the coverage gap "no advisory data" (unknown)
   for the kernel, never "up to date". *Done 2026-12-19 ([findings.md](findings.md#ubuntu-hosts)):
   Canonical's rows in the tracker's form (standard fix first, else Ubuntu Pro's, marked), the
   same assessment, origin and lifecycle; `provenum where` answers Ubuntu hosts with Canonical's
   data; Ubuntu's kernel is a gap until PR 3.*
3. Ubuntu kernel variants and Livepatch (below); the same coverage gap for FIPS, Realtime and
   BlueField kernels as in PR 2. **A host's kernel variant missing from a CVE's variant list
   (`feed_ubuntu_kernel`) is "no data" (unknown), never "not affected"** (decided 2026-12-19),
   secured by a test. **The running kernel is mapped to the right source package**: several
   sources build images of the same variant (`linux` builds `linux-image-unsigned-*`,
   `linux-signed` the signed `linux-image-*`; likewise `linux-hwe-6.8` and
   `linux-signed-hwe-6.8`), and Canonical's data names only the variant (`linux`,
   `linux-hwe-6.8`). Tested with real package names (requested 2026-12-19). *Done 2026-12-20
   ([findings.md](findings.md#ubuntu-hosts), ADR 0010 amendment): the variant from the image's
   source (`linux-signed[-<variant>]`), the build from `uname -r` and `uname -v`, the next kernel
   by the meta package's candidate and that variant's own row (meta packages move to newer
   series); a missing variant is no data, secured by tests in the matcher and `provenum where`;
   Livepatch as decided. The variant query takes about 100 ms per variant and release on real
   data, once per generation. A CVE without data for the host's variant that would be an
   alert (CISA KEV, watchlist, EPSS at or above the threshold) is to check (unconfirmed finding,
   KEV alert for a KEV one, host gap; requested 2026-12-20, extended in PR 4); the others count
   in a quiet note on the host, which leaves the host's state as it is.*
4. Ubuntu hosts: phased updates (moved from "Later"), outdated package lists, the UI checks.
   Seen in PR 2: the web UI still says "not from Debian" for an Ubuntu host's packages (Assets),
   "Debian's tracker does not list it" in the header of a CVE search on an Ubuntu-only fleet, and
   the declared-versions card names Debian; the API should give the distribution instead. *Done 2026-12-20: phased updates marked ("N phased: apt upgrade may hold back"), "apt lists N days old" on Ubuntu, the UI's distribution names from the API; first, kernel CVEs without data for the variant are to check for every alert class, the rest a quiet note (requested 2026-12-20).*
5. Container package matching for Ubuntu-based images. *Done 2026-12-20 ([where.md](where.md#containers)).*
6. Restart gap (`/var/log/dpkg.log`), right after the step 2b item "rows kept for a restart". It uses
   the one process → package attribution of `procmaps` (libraries from `/proc/<pid>/maps`), which
   ADR 0017 uses too: one attribution, not two. *Done 2026-12-20 ([findings.md](findings.md#restart-needed),
   ADR 0010 amendment, ADR 0017 note): process start times in `procmaps`, collector `dpkglog`,
   the version loaded starts the row kept for a restart, else P2 "security relevance unknown";
   the attribution is `collect.ProcMapsResult.Processes`.*
7. Container action kinds `image-refresh` and `image-rebuild`; for fixes only Ubuntu Pro has in
   Ubuntu containers, "rebuild with Ubuntu Pro" and "move to a newer base release" (below). Split
   by the user on 2026-12-21 (ADR 0015 amendment): **7a** the image actions, which replace the
   container alerts for what an image fixes, with the origin rules (`images.own`, or no repository
   digest: built locally); **7b** one `image-rebuild` of variant `ubuntu-pro` per image for the
   fixes only Ubuntu Pro has, naming the newer releases with standard support whose archive has
   them. *7a done 2026-12-21 ([actions.md](actions.md#images-image-refresh-image-rebuild)); 7b done
   2026-12-21 (same section, ADR 0015 refinement).*

- [x] Canonical OSV import (`Ubuntu:*`, `Ubuntu:Pro:*`), Ubuntu priority; real excerpts (CC BY-SA 4.0, attributed); fuzz target *Done 2026-12-19 ([feeds.md](feeds.md#ubuntu-osv), ADR 0009 amendment): feed `ubuntu-osv`, option B (kernel rows compacted per release, CVE and archive): 208,641 rows, about 2 min and 100 MB per import on the development machine ([benchmarks.md](benchmarks.md#ubuntu-advisory-import)). Nothing matched yet (PR 2)*
- [x] Reason "fix only via Ubuntu Pro" for `fix_published`, with the `apt-sources` variant `enable-esm` *Done 2026-12-19 ([actions.md](actions.md#package-sources-apt-sources)): only on a host without ESM lists or suites, and only while such a fix waits; `enable-esm` counts only those findings, the other causes do not*
- [x] Ubuntu kernel variants: `linux-signed-*`, `linux-image-*`, `linux-modules-*` → their variant (`linux`, `linux-hwe-*`, `linux-aws`, `linux-azure`, `linux-gcp`, …), with their own tests *Done 2026-12-20 (M3b PR 3)*
- [x] Livepatch: collector field for enabled live patches (`/sys/kernel/livepatch`). **No false all-clear (decided 2026-12-19, amends ADR 0010):** a kernel finding stays as it is while a livepatch is active, with the note "Livepatch active, coverage not checked"; a kernel KEV entry stays an alert; `host-reboot` is never left out unless it is shown that the active livepatch covers exactly this CVE (Canonical's LSN data, later) *Done 2026-12-20 (M3b PR 3): `kernel.livepatches` in the snapshot; note on every kernel finding, host gap, note on `host-reboot`; Debian hosts (kpatch) the same*
- [ ] Kernel CVEs "to check" only through the watchlist, summed up (decided 2026-12-20): a watched package that matches the kernel (`linux*`) makes every CVE without data for the running variant to check, about 3,000 unconfirmed findings for `linux-hwe-7.0` on 24.04. Those that are to check through the watchlist alone become one finding per host and variant, with their number and a link to the list; those in CISA KEV or at or above the EPSS threshold stay one finding each
- [x] A watched binary package also matches its t64 name (seen in the demo on 2026-12-20, before PR 5): `libssl3` watches `libssl3t64` on Debian 13 and Ubuntu 24.04 (the 64-bit time_t rename), and `provenum where libssl3` finds it, which said "not installed" for such a host before *Done 2026-12-20 ([actions.md](actions.md#watchlist), [where.md](where.md)): binary entries and name searches take `<name>t64`; the watchlist row says so ("also libssl3t64 (renamed for 64-bit time_t)"); tested with the real Ubuntu 24.04 package list*
- [x] Container package matching for Ubuntu-based images *Done 2026-12-20 ([where.md](where.md#containers), [findings.md](findings.md#ubuntu-hosts)): an Ubuntu container is matched with Canonical's data for its own release (`VERSION_ID`), whatever its host runs, in its own scope; "fixed in Ubuntu: pull or rebuild the image" (search state, container list and page, CLI, container alerts; the API gives the container's `distribution`). A fix only Ubuntu Pro has is in no public image: `affected` with the reason "fix only via Ubuntu Pro (ESM): not in the public images", never "pull or rebuild"; its container alert says "fix only in Ubuntu Pro". Kernel packages in a container say nothing (the kernel is the host's); a CVE Canonical lists, but not for the container's release, is unknown, as on hosts; an image moved to another distribution closes its findings. Tested with the real `ubuntu:24.04` package list (`testdata/rootfs/ubuntu-24.04`). Not yet seen on a real host with running Ubuntu containers (M3b acceptance)*
- Container package matching for Debian-based images: moved to M4 step 2.5 (ADR 0015, 2026-12-13); the container action kinds stay below
- [x] Container action kinds: `image-refresh` (digest via local data only for now), `image-rebuild` (origin rules), with container package matching (moved from M3a, ADR 0012) *Done 2026-12-21 (M3b PR 7a, [actions.md](actions.md#images-image-refresh-image-rebuild), ADR 0015 amendment, migration 0034): one action per image across hosts, its targets the running containers (`targets[].container`); `image-refresh:<repository>:<tag>` for upstream images ("Pull and recreate nginx:1.27 · 4 containers on 3 hosts"; a pinned digest says "pin a newer one"), `image-rebuild:<repository>` for own ones (`images.own`, or no repository digest); priority per container: CISA KEV P0, watchlist P1, otherwise P2 (EPSS a reason only); the digests the hosts report, "its containers run 2 digests" when they differ; what stays open counted per container; progress in the effect ("2 of 5 containers updated", by the packages read from the running container, not by tag), closed when no container has a fix pending, containers not assessed named apart. Container alerts remain only for KEV or watched findings no image fixes ("Mitigate in image …"). The container list and page name the image action; `provenum actions show` lists containers and the evidence names them. Memory and time measured with `BenchmarkImageActions` ([benchmarks.md](benchmarks.md#image-actions-development-machine-not-a-reference)); not yet seen on a real host with running containers (M3b acceptance)*
- [x] Actions for fixes only Ubuntu Pro has in Ubuntu containers (M3b PR 7b; one `image-rebuild` of variant `ubuntu-pro` per image, decided 2026-12-21, ADR 0015 amendment; migration 0034 already allows the variant; requested 2026-12-20 after PR 5): such a finding is `affected` with the reason "fix only via Ubuntu Pro (ESM): not in the public images" (`match.reasonProImage`), and its container alert only says "Mitigate in image … : fix only in Ubuntu Pro". Offer what helps instead of only "no fix yet": "rebuild with Ubuntu Pro" (an image built with Ubuntu Pro attached gets the ESM fix) and "move to a newer base release" (a release whose standard archive has the fix, or that still has standard support), above all for `ubuntu:20.04`, where most new fixes are ESM-only. With PR 7 *Done 2026-12-21 ([actions.md](actions.md#images-image-refresh-image-rebuild), ADR 0015 refinement): `image-rebuild:ubuntu-pro:<repo>[:<tag>]`, one per image, upstream images too; it replaces the container alert for these fixes (decided 2026-12-21); per newer LTS release with standard support (fresh endoflife.date data) "N of M fixed in its standard archive", those listed there without a fix and the unknown ones apart (decided 2026-12-21), of those two, the ones in CISA KEV and on the watchlist counted, their IDs in each finding's evidence (`newer_releases`, decided 2026-12-21); "or on a newer base release" in the title when one fixes any; the API's `containers[].action` became `containers[].actions` (a container can have both image actions). Tested with synthetic rows (`TestUbuntuProImageActions`, `TestUbuntuProNotable`, end to end `TestUbuntuProEndToEnd`; summary, Docker host's page, queue, container list and evidence with a P0 from CISA KEV and a P1 from the watchlist: `TestSummaryUbuntuProActions`); not yet seen on a real host with running Ubuntu 20.04 containers (M3b acceptance)*
- [x] Fallback hint on `image-refresh` (M3b PR 7b, asked by the maintainer on 2026-12-21 for #128): when pulling brought no fix, a rebuild is needed. Detectable once a container was recreated (a new digest or image ID) and its packages still have the same fixes pending: then say "the registry's image has no fix yet: rebuild it on a freshly pulled base image, or wait for the upstream image" instead of only "pull and recreate" *Done 2026-12-21 ([actions.md](actions.md#images-image-refresh-image-rebuild)): compared with the digest line the open action stored for the target (host and container name: a recreated container is a new workload); the target's line is kept while it runs that image; every target so: "Rebuild nginx:1.27 or wait for upstream". A recompute while the recreated container has no findings yet would close a one-target action and lose the comparison (not seen in tests: matching runs before the recompute)*
- [ ] Watchlist: a watched finding whose fix only Ubuntu Pro has in a container counts as "no fix yet" (`container_no_fix`), although it now has an image action (`ubuntu-pro`); count it with the containers that have an action, or apart (found in PR 7b)
- [ ] The search links a container's "fixed in Debian: pull or rebuild the image" to its open image action, as it links a host's fix to its upgrade (found in PR 7a; `ActionsBrief` holds only the targets' host IDs, so the index needs the containers too)
- [x] Restart needed for upgrades before the first scan (known gap, ADR 0010, decided 2026-12-07; moved from M3a, ADR 0012): collect process start times (`/proc/<pid>/stat`) and the upgrade history from `/var/log/dpkg.log` (read-only). A process that started before the upgrade that replaced its files opens the advisories whose fix lies between the previous and the current version, with "restart needed"; without a log entry, `service-restart` with "restart needed, security relevance unknown", not downgraded to P3 *Done 2026-12-20 (M3b PR 6, [findings.md](findings.md#restart-needed), [collect.md](collect.md), ADR 0010 amendment): `restart_needed[].start` from `/proc/<pid>/stat` and `btime`; collector `dpkglog` (rotated and gzip logs, local time by `/etc/localtime`, only the packages still loaded; an upgrade counts from its `status unpacked` entry, seen in a real Debian 12 log); the version the first-started process loaded starts the row kept for a restart, on the first scan too; otherwise the pending restart names why, and `service-restart` is P2 "security relevance unknown", not P3. Tests in collect, upgradelog, ingest, the matcher and actions. Not yet seen on a real host (M3b acceptance)*
- [x] Phased updates (`Phased-Update-Percentage`, moved from "Later" on 2026-12-19): `apt upgrade` may hold back a phased package, `apt list --upgradable` lists it; the pending updates count it as the latter. Collect the field and say "N phased: apt upgrade may hold back" (wording decided 2026-12-20) *Done 2026-12-20 ([assets.md](assets.md), [collect.md](collect.md)): `available[].versions[].phased` in the snapshot (real noble-updates list: libssl3t64 at 15 %); pending updates count a phased candidate and mark it. The wording is "N phased: apt upgrade may hold back", not "held back" (maintainer, 2026-12-20): apt decides per machine from `/etc/machine-id` (apt_preferences(5), apt's policy.cc), which is not collected, so some hosts get the update. Whether apt exempts security updates from phasing is not documented and not modelled (Ubuntu's security pocket gives no percentage)*
- [x] Outdated package lists (`lists_outdated`, v0.1 item "Pending updates never up to date with stale package lists"): Ubuntu keeps "apt lists N days old"; hosts without apt (RHEL family, Alpine) get the cause text from their package manager, never a fixed "apt lists" (decided 2026-12-19) *Done 2026-12-20: an Ubuntu host with Canonical's data has "apt lists N days old" in its pending updates and as the cause of "refresh package lists" (test); the text comes from apt, the only package manager with an inventory so far. Hosts without apt have no package inventory ("—"); their cause text comes with their collector (RHEL family, Alpine under "Later")*
- [ ] Web UI: Canonical's data credited where it is shown and on the about/feeds page (CC BY-SA 4.0, attribution); Ubuntu-specific reasons ("fix only via Ubuntu Pro") and Livepatch states checked in the UI; container actions (`image-refresh`, `image-rebuild`) checked in the UI *Ubuntu part done 2026-12-20 (PR 4): the data sources, Canonical's with CC BY-SA 4.0, at the bottom of every page (no about page yet); Livepatch on the host page's kernel; "not from Ubuntu", the CVE header ("Canonical's data does not list it") and the declared-versions card from the API (`distribution`, `not_listed`, `from`); the reasons are rendered as the server gives them. Still to check by eye in the UI with an Ubuntu host; container actions with PR 7 (7a: the action page lists containers as targets with a link to each, the container list and page link the image action; to check by eye; 7b: a container's page lists both its image actions when it also has fixes only Ubuntu Pro has)*

**"Not affected" on Ubuntu (found in PR 2, decided 2026-12-20):** Canonical's OSV data leaves out
both "not affected" and "not checked" (no record for the release), so `provenum where` answers
"not affected" for no Ubuntu host: absent is unknown (principle 2). No second source in M3b; the
acceptance asks for installed fix versions and a correct "unknown" instead (below). Canonical's CVE
tracker data is under "Later".

**Acceptance (M3b, ADR 0012, ADR 0015):** **KEV and backport cases (Ubuntu part):** as in M4 step 2 for Ubuntu: the KEV cases complete, at least 5 backport cases, 3 cases "fix version installed, nothing to do", 1 case where "unknown" correctly appears because Canonical does not list the CVE (no "not affected" for Ubuntu, decided 2026-12-20), answered by `provenum where` (replaces the sample of about 25 arbitrary findings, ADR 0015). **Recall:** the M3a recall run repeated for Ubuntu with an older `ubuntu:24.04` image pinned by digest, including the kernel. **Containers and restarts (moved from M3a, ADR 0012):** on a test host with running containers, findings of Debian- and Ubuntu-based images are found and lead to `image-refresh`/`image-rebuild`; a service started before an upgrade installed before the first scan is reported as needing a restart.

---

## v0.1 release (after M3a, M4 and M3b, ADR 0012)

Released only when M3a, M4 and M3b are complete, each with its acceptance. v0.1 **supports and
tests linux/amd64 only**; arm64 builds are shipped but not tested.

**Scope (cut on 2026-12-21).** In v0.1, each an item below:

- the VM round: acceptance of M4 step 2 and of M3b, with the reference measurement of the
  `ubuntu-osv` import
- containers say unknown for a CVE their distribution does not list, as hosts do
- "unconfirmed" counted in the same unit everywhere
- "Refresh package lists" also without advisory data
- KEV fallback
- licence notices: third-party, and the licence of the Debian Security Tracker data
- a bundle import does not replace newer data
- no upload lost after its retries
- the apt list age of a frozen security mirror
- README quickstart and the release
- the three flaky tests, as the first code PR
- small UI items (b) and (d): what the start page counts; (e) the menu without pages that do not
  exist yet (requested 2026-12-22)
- "Add host" in the web UI, as the next PR after the Docker image (decided 2026-12-22)
- the CLI inside the Docker container, as the PR after "Add host" (decided 2026-12-22)
- a new admin token when only the admin password is left (`tokens recover`, requested 2026-12-22)
- the Docker image from GitHub Container Registry with a fixed version in `compose.yaml` and the
  README, as part of the release (decided 2026-12-22)

Moved to "Later": arm64 testing, the full level 3 evidence view, the `aptsources` runtime, the
scan schedule after a pause and "Fix package sources". On 2026-12-22, to make room for "Add host":
the small UI items (a) and (c), the CVE IDs of the Ubuntu Pro image action and the decision on
`apt_lists_max_age`; what makes the start page or empty views clearer stays in v0.1.

- [ ] README quickstart with screenshots; first GitHub release with signed binaries, `.deb`, SBOM.
      The Docker image goes to GitHub Container Registry with the release and only after the
      maintainer's approval (decided 2026-12-22); until then nothing is published. With it,
      `compose.yaml` and the README name the published image with a fixed version
      (`ghcr.io/ropslabs/provenum:<version>`), so that users build nothing: today `compose.yaml`
      builds the image locally (`build: .`, `image: provenum:local`).
      "Add host" in the web UI shows, before the setup command, the lines that download the
      `provenum-collect` `.deb` of the server's own version from the release and check its SHA256,
      and the way for targets without internet: download on a workstation, check, `scp` to the
      target, `apt install ./…deb` (requested 2026-12-22, ADR 0019)
- [x] Docker image and `compose.yaml` (requested 2026-12-22) *Done 2026-12-22 ([docker.md](docker.md)):
      distroless static (nonroot) by digest, read-only root file system, no capabilities, two named
      volumes (data, master key; backed up separately), port on `127.0.0.1` only, no `docker.sock`.
      `init` runs by hand (`docker compose run --rm provenum init`) and shows password, token and
      public key on the terminal only (`--terminal-only`, no file); the server and `init` name a
      missing half (database without key, key without database) and never create or replace one;
      `provenum ssh-key`, `provenum healthcheck`. linux/amd64 only. CI job "Docker image"
      (`make docker docker-test`): start without init, init, second init, restart, replaced
      container, both half installations, mount points with mode 0755 (an empty one is closed to
      0700 by `init`, one with contents refused as before) and a volume owned by root. Required
      check `Docker image` (decided 2026-12-22; ruleset changed by the maintainer)*
- [x] "Add host" in the web UI (moved into v0.1 on 2026-12-22; done 2026-12-22, PR 2 below): the UI shows the
      command to run on the target (user, sudoers rule and `authorized_keys` line for SSH installed
      mode), then the operator confirms the host key (fingerprint checked on the host itself, as
      `provenum hosts add` does; no trust on first use). Provenum never asks for or stores root
      credentials of a target
      *Plan approved 2026-12-22 ([ADR 0019](adr/0019-add-host-in-the-web-ui.md)): installed mode
      only, the package is a prerequisite, the operator pastes the printed fingerprints, a command
      without sudo stops with a message. PR 1 (server, 2026-12-22): scope `host-setup` for admin
      users' sessions (`internal/server/auth`, `api/session.go`), `GET /api/v1/host-setup`, the
      setup and removal commands (`internal/server/hostsetup`, golden files, word for word in
      [hosts.md](hosts.md#setup-command)), confirmation from pasted `ssh-keygen -lf` lines,
      integration tests of the command on Debian 12 and Ubuntu 24.04
      (`test/integration/hostsetup_test.go`; must be in `main` before PR 2).
      **PR 2 (web UI):** "Add host" form (name, address, port) → `POST /api/v1/hosts` → the
      package lines (release item above) and the command to copy → paste the printed lines →
      `POST /api/v1/hosts/{name}/host-key` with `text` → `POST /api/v1/scans` for the host → the
      result. Errors in plain words: not reachable (`key_error` of the host, `502`), login refused,
      sudo rule or package missing, distribution not supported (from the scan's error); a key
      change shows a red warning and no confirm button (the server refuses anyway); the removal
      steps; without hosts the start page leads to "Add host"; a host without feed data reads
      "unknown", never "up to date". Vitest tests for each*
      *PR 1b (2026-12-22, before PR 2): the user on targets is `provenum-collect`, no longer
      `provenum` (the Provenum server's own user, which the role took over when a server inventoried
      its own machine): setup and removal commands, role default, `hosts add`/`hosts import`/API
      default, demo, test VMs. The command and the role stop and change nothing if the user exists
      with another home or the home belongs to another user. Hosts added before keep their stored
      user; `hosts import` keeps it unless `--user` or `--ansible-user` is given
      ([hosts.md](hosts.md#hosts-set-up-with-the-user-provenum)). Tested with the server package and
      the collector on one host, by command and by role (`TestServerAndCollectorOnOneHost`)*
      **PR 2 plan, approved 2026-12-22** (replaces "Vitest" above): page `web/src/AddHost.tsx`
      (route `/hosts/new`), logic in a plain TS module; state always from the server, so a host in
      `pending_host_key` resumes after a reload, **with the package lines and the command again**, not
      only the paste step; without hosts the start page leads to "Add host", with hosts a button in
      the host list; shown only to sessions with `host-setup`. Command exactly as the server sends it,
      selectable text plus a copy button that works without the Clipboard API, one sentence on what
      it changes. Before the release no download link: the package step shows how to build the
      `.deb` and copy it with `scp`. Key mismatch: red warning, no confirm button, the CLI way
      (`provenum hosts confirm-key`, also with Docker: next item). Every error names cause and next
      step; "login refused" also mentions `AllowUsers` in `sshd_config`. Removal steps on the host
      page. The maintainer's points:
      1. Tests: logic with `node --test`, plus Playwright against the real server; no vitest.
         Playwright pinned, Chromium only, few runs: add host to scan, resume after reload, key
         mismatch, non-admin. In the existing Integration job, so the ruleset stays the same. Also a
         run against a real container as the target.
      2. A host not reachable when added: check what happens today; no host may be left that the UI
         cannot resume.
      3. A mistyped address: the UI may discard a host, but only if its key was never confirmed and
         it was never scanned; the server enforces it. Amend ADR 0019; tests for allowed and refused.
         If this grows bigger than expected: report first.
      4. Resuming shows package and command too, not only the paste step.
      5. A failed first scan (e.g. package missing): show the cause and offer "Scan again" without
         starting over.
      6. "Feeds are still loading" only while they really load; on an error or without network the
         page says so. Never "up to date" without data.
      7. Screenshots not in the repository: stored locally, path in the report, no public IPs on
         them. The report names the test for each point.
      *PR 2 done 2026-12-22 ([hosts.md](hosts.md#add-host-in-the-web-ui)): `web/src/AddHost.tsx`
      (route `/hosts/new`, `?host=NAME` resumes), logic in `web/src/addHost.ts` with `node --test`
      (`web/test/addhost.test.mjs`), Playwright 1.66.1 (Chromium only) in `web/e2e`, started by
      `TestWebUIAddHost` (`test/integration/webui_test.go`: the built server and a Debian 12
      container as the target, the command read from the page and run in the container) inside the
      Integration job. Server: `POST /api/v1/hosts/{name}/discard` for `host-setup` and `admin`
      (`store.DiscardHost`; ADR 0019 amendment): active, SSH installed mode, key never confirmed, no
      scan run, no snapshot or inventory, no token; a session only for the user `provenum-collect`.
      Not built, deliberately: a "check again" for an unreachable host (a key scan needs `admin`, the
      scope stays as it is; confirming the key scans again), "Scan now" after a reload while a scan
      still runs (the server answers "already running"), a non-admin user in the browser tests (no
      way to create one yet: the UI side is tested with an intercepted `whoami`, the server side in Go).
      Screenshots: kept outside the repository, named in the PR. Before the merge (requested
      2026-12-22): every hint names the user stored for the host, never a fixed one (`runError` in
      `providers/ssh`, the page's advice and removal steps; hosts set up before keep `provenum`), and
      a host scanned before whose latest scan failed is no longer "Setup not finished". After the
      screenshots: step 1 in two blocks (workstation, host; `scp -P` for a port other than 22), the
      result counts only what was asked (unknown with the reason, never 0) and the installed
      packages with "Where does openssl run?"*
- [x] **After "Add host", its own PR:** the CLI inside the Docker container (moved into v0.1 on
      2026-12-22: with a key mismatch the web UI points to `provenum hosts confirm-key`, which must
      work with Docker too). `docker compose exec provenum provenum where openssl`, found
      2026-12-22 with the Docker image: the CLI keeps its token in `~/.config/provenum/cli.yaml`,
      which the read-only root file system does not allow, and a token must not be passed in an
      environment variable. Possible: a token file in a volume read by a new option, or a local
      admin path that reads the database like `provenum ssh-key`
      *Done 2026-12-22 ([docker.md](docker.md#the-cli)), plan approved that day with a third volume:
      `cli` at `/var/lib/provenum-cli` (nonroot, 0700 in the image), `XDG_CONFIG_HOME` points there,
      so `docker compose exec provenum provenum login` (once, the init token pasted or on stdin)
      stores `provenum/cli.yaml` (0600) there; the CLI calls the server inside the container
      (`127.0.0.1:8080`) with the token's scopes, no local path around the API. Readable by the
      server process (same user, already holds database and master key), root and the `docker`
      group on the host; not in the image, environment, arguments, logs or the data/key backups. New
      setting `cli_command` (`PROVENUM_CLI_COMMAND`, default `provenum`, the image sets
      `docker compose exec provenum provenum`; plain words only): in the server's hints (skipped
      scans, key mismatch, archived hosts), in `GET /api/v1/host-setup` for the web UI (key change:
      the command to copy, the other CLI lines on the page) and in `init`. `init` says what password
      (web UI) and token (CLI, with the login command) are for, and to write both down now; no more
      "use it as PROVENUM_TOKEN". `provenum tokens list` / `revoke ID` (admin scope, thin API
      wrappers, no secret or hint shown). Host names with shell characters refused on every way
      (`TestHostNameCarriesNoShell`); the web UI writes a name into a command only if the server
      would accept it, else `NAME` (`cliCommand`). `scripts/docker-test.sh`: login from stdin,
      whoami, where, `hosts add` and `confirm-key` after a real key change of an sshd container,
      again after the container was replaced, token not in configuration, image or log, revoke and
      removal. Open: a new admin token when only the admin password is left (no way today; the init
      token never expires; done in the next item)*
- [x] A new admin token when only the admin password is left (requested 2026-12-22, small PR after
      the CLI inside the container) *Done 2026-12-22 ([server.md](server.md#authentication),
      [docker.md](docker.md#the-init-token-and-a-lost-token), ADR 0019 amendment):
      `provenum tokens recover` (Docker: `docker compose exec provenum provenum tokens recover`)
      runs on the server like `ssh-key`, reading the database directly, no API route. It asks for
      the admin password on a terminal without echo (never argument, file or environment), checks
      the argon2 hash and creates a token with the init token's scopes (`read`, `plan`, `admin`;
      `--name`, default `recovered`; `--user`, default `admin`), shown once on the terminal; without
      a terminal on standard input and output it stops before it asks or creates anything. Audit:
      `token.recover` and `token.recover.denied` (actor `local`; new `store.AppendAudit`). Older
      tokens stay valid; the output points to `tokens list` and `tokens revoke`. Works while the
      server runs (busy timeout of the store). Tests: `TestTokensRecoverWhileServerRuns`,
      `TestTokensRecoverNeedsTerminal`, `TestTokensRecoverRefusals`, `TestAppendAudit`;
      `scripts/docker-test.sh` after revoking the init token. A lost admin password still cannot be
      reset (no command sets a new one)*
- [x] Branch protection on `main` with the CI jobs as required checks, as soon as the repository is public (not available for this private repository on the current GitHub plan) *Public since 2026-12-09; ruleset active since 2026-12-09 with the six required checks, secret scanning with push protection on; settings in [repository.md](repository.md)*
- [x] The web UI opens in every common browser: the server certificate must be one Chrome, Firefox and Safari accept, and TLS 1.2 only with the cipher suites they offer (requested 2026-12-16 after the M4 step 2 acceptance: the Ed25519 certificate of ACCEPTANCE step 1 worked with the CLI and `curl`, and Chrome refused it with `ERR_SSL_VERSION_OR_CIPHER_MISMATCH`) *Done 2026-12-16 ([server.md](server.md#tls)): the server checks the key at start against the signature schemes of Chrome, Firefox and Safari and refuses Ed25519, ECDSA P-521 and RSA under 2,048 bits, naming the browsers; TLS 1.2 with the ECDHE AEAD suites only; handshake test with browser settings; ACCEPTANCE creates an ECDSA P-256 certificate, and opening the web UI in a real browser is a required step. `--ca-file`, the Ansible role (`curl --cacert`) and loadgen take the certificate as their CA whatever its key and are unaffected*
- [ ] Licence notices: (a) third-party notices shipped with the binaries and packages (Go modules,
      the web UI's npm runtime dependencies and fonts): so far only the two font licences are
      served by the UI under `/licenses/`; (b) licence of the Debian Security Tracker data
      clarified (ADR 0009, ADR 0011): test data excerpts, passing the data on in the offline
      bundle, licence or attribution; docs, fixtures and the offline export follow the answer
- [ ] KEV with CISA's GitHub repository `cisagov/kev-data` as fallback source (requested 2026-12-13 after cisa.gov refused the test VM with HTTP 403; no working around blocks). Checked 2026-12-13: the repository belongs to CISA's verified GitHub organisation, is CC0 like the catalog and was byte for byte identical that day (`catalogVersion` 2026.12.11). Its README says "within minutes", but over the last 30 catalog versions the commit came 53 min to 12 h after `dateReleased` (median about 3 h, 8–12 h in five of the last eight). Decided 2026-12-13 because of that lag: **cisa.gov stays first, `cisagov/kev-data` only as the fallback** when cisa.gov fails (refused, unreachable, invalid data); `provenum feeds` and `GET /api/v1/feeds` show the source the current data came from; the credit stays CISA (CC0). Bundles: the repository sends no `Last-Modified` (checked 2026-12-21), so a bundle import compares KEV by the catalog's `dateReleased` (since 2026-12-21); keep that date for data from the fallback, and never order KEV data from the two sources by when it was checked
- [x] Feed import: a bundle replaces newer data of feeds without a data date (endoflife, debian-security-support) *Seen 2026-12-13: importing a bundle checked 17 h earlier replaced the server's endoflife data checked 5 min before (9,560 → 9,539 records). Compare the time the data was checked when there is no data date*
      *In v0.1 (decided 2026-12-21): older data can hide a new KEV CVE. Read in the code that day:
      `notOlder` compares the source's `Last-Modified`, so a feed is protected only when both the
      current and the bundled data have one. The PR checks for KEV, and for the KEV fallback source
      above, whether `Last-Modified` can be missing*
      *Done 2026-12-21 ([feeds.md](feeds.md#offline-servers), ADR 0011 amendment). Headers checked
      that day: endoflife.date, the debian-security-support archive and `raw.githubusercontent.com`
      (the KEV fallback) send no `Last-Modified`; cisa.gov, EPSS and ubuntu-osv do. Both KEV sources
      carry the catalog's `dateReleased`, now kept as the feed's `data_date` (`catalogVersion` as
      `data_version`). A bundle replaces a feed's data only when the best evidence both have shows
      it is at least as new: the data's own date (KEV, EPSS), else `Last-Modified`, else the bundle's
      checked time against the server's last successful check; otherwise the feed is `unchanged`
      with the reason "current data newer: …" (`--force` overrides, audited). Not a feed error, also
      for older `Last-Modified` data (until then `failed` and a `last_error`): the feed's status,
      `Failing()` and an earlier real error stay as they were.
      `TestBundleKeepsNewerDataWithoutSourceDate`, `TestBundleKeepsNewerKEVWithoutLastModified`,
      `TestNotOlder`, `TestBundleOlderIsNotAFeedError`. The checked-time rule holds only for one source: the KEV fallback relies on
      `dateReleased` (a later check at the lagging repository can return an older catalog)*
- [ ] **`tokens revoke ID` with an ID that starts with `-`** (found 2026-12-22 in `make check` of
      the `tokens recover` PR: `TestTokensCmd` failed with "unknown shorthand flag: '5' in
      -50R2…"). IDs are base64url (`auth.NewID`), so about 1 in 64 starts with `-` and cobra reads
      it as flags; `provenum tokens revoke -- ID` works. Fix: new IDs never start with `-` (or `_`),
      the test covers such an ID, and the docs name `--` for IDs made before. Also flakes
      `TestTokensCmd` and `scripts/docker-test.sh` (1 run in 64)
- [ ] **Flaky tests: `TestScanJournalAndInventory`, `TestFeedsListAndSync`, `TestSchedule`** (merged into one item on 2026-12-19; likely one cause). Wall clock stepping backwards (an NTP step, a resumed VM; on the WSL development machine about 2.9 s every 32 s, measured 2026-12-13) breaks orderings by wall-clock time. The three tests fail now and then in `make check` and pass alone (about 1 run in 40 each, more often under load); to be resolved for good before v0.1 (decided 2026-12-13): the cause fixed and shown by a test with a clock that steps back, not hidden by retries or longer waits. First code PR after the scope cut; `TestFeedsListAndSync` failed in 4 of 6 local runs on 2026-12-21 (3 in a row), so find the cause first (dates or clock in the test data?) instead of rerunning until green. First check whether `TestSchedule` has the same cause:
  - **Feed failures hidden** (`TestFeedsListAndSync`): *fixed 2026-12-21.* `feeds.Status.Failing()` ignored an error dated before the last success, so after a step back a fresh failure was not shown (API, CLI, web UI: a silent all-clear on real servers too, for as long as the step). Every success already clears the error, so a stored error alone now means "the latest attempt failed"; `TestFailingAfterClockStepsBack`
  - **Scan schedule** (`TestSchedule`, `internal/server/scan`): failed once in `make check` on 2026-12-19 ("calls after 3 rounds: map[a:1 b:1]") and passed 5 times alone; the scheduler waits with timers and compares wall-clock times (see also "Scan schedule and daily rematch follow the wall clock" under "Later"). *Probably fixed by #136, to be observed: after a step back the running round waited for times measured from its old start, so scans paused for as long as the step. A round that began after now is now dropped and a new one begins; `TestScheduleAfterClockStepsBack`. That this was the failure above is likely but not shown: it was not reproduced* Criterion (decided 2026-12-21): tick it before the v0.1 release if `TestSchedule` has not failed again by then
  - **Scan rejected as older** (`TestScanJournalAndInventory`): ingest orders snapshots by the server's receipt time (ADR 0007 amendment) and rejects one received "before" the last ingested; after a step back the next scan of the host fails with "snapshot was received before the last one ingested" (`TestScanJournalAndInventory`). Fix: order the ingests of one host by a sequence the server assigns (per host, under the ingest lock), keeping the receipt time for display and staleness only *Fixed 2026-12-21 (ADR 0007, amendment of 2026-12-21): the ingester numbers snapshots in memory as they reach ingest and serialises a host's ingests; a lower number than the last one written is refused. The receipt time is still recorded and may now step back with the clock; `TestIngestAfterClockStepsBack`, `TestIngestRaceKeepsNewer`, `TestIngestAfterRestart`, `TestScanAfterClockStepsBack` (replaces `TestScanKeepsALaterReceipt`, which held the old rule)*
- [x] **Feed sync and staleness after a clock step back** (found 2026-12-21, not a test flake): `due()` treats a last attempt in the future as "tried just now", and `Status`/the EOL and data-source checks treat a last success in the future as fresh. After a correction of a clock that ran ahead by a day, no feed is fetched for over a day and all show `ok`. Fix: a time in the future counts as due; decide whether it also shows as a gap; test with a clock that steps back *Done 2026-12-21: a last attempt or success after now counts as due, so the feed is fetched within a minute (a failed fetch is retried as usual and shows through `Failing()`); `TestDueAfterClockStepsBack`. No gap of its own: what a fetch cannot correct is under "Later"*
- [x] Pending updates never "up to date" with stale package lists (drill 2026-12-17, moved to v0.1 on 2026-12-19: it can falsely reassure in an emergency, also item (a) below): snapshot12 with lists 199 days old showed "up to date" in the assets view; it must read "unknown: package lists N days old" (same rule in `provenum hosts updates`, API and UI) *Done 2026-12-19 ([assets.md](assets.md)): the match state's pending updates carry `lists_outdated`, the cause of "refresh package lists" (lists older than `apt_lists_max_age`, none for the release or its security suite), measured also before advisory data is loaded; `GET /api/v1/hosts/{name}/updates` takes it from the match state. None pending with it is "unknown: apt lists 199 days old" in the host list, the host page and `provenum hosts updates` ("refresh package lists, then scan again"); with packages pending, "or more" and a note that more may be pending. The wording stays "apt lists N days old", as in the routine line and the refresh action.*
- [ ] "Refresh package lists" also without advisory data (seen 2026-12-19 while fixing the item above, v0.1 as the same topic): for a host whose release has no advisory data (tracker not loaded, release not imported) the routine line and `pending.apt_sources` get no "refresh package lists", although its pending updates say "unknown: apt lists N days old". `aptIssues` needs `in.Release`, which `match.Service.plan` sets only after the tracker check; measure the package sources with the asset's codename before it, as the pending updates already are, and test the routine line without tracker data
- [x] CVE answer line: never "No action needed: …" while unknown or "declared by images (not assessed)" remain (drill 2026-12-17, moved to v0.1 on 2026-12-19: it can falsely reassure in an emergency). Limit the statement to the hosts it covers, e.g. "No action needed on 3 hosts · unknown on 1 · declared by images (not assessed) on 1 container" *Done 2026-12-19 ([where.md](where.md#a-cve)): "No action needed on N hosts and M containers: …" counts the hosts and containers it covers, as "Action needed on …" does, with one state named in the head ("No action needed on 1 host: not installed · declared by images (not assessed) on 2 containers"); also when nothing is unknown, so the line always says how far it reaches. API level and colours unchanged*
- [ ] A CVE the container's distribution does not list: containers say "unknown", as hosts do (requested 2026-12-20 after M3b PR 5). For a host, `provenum where CVE-…` says "Debian's tracker does not list CVE-…" or "Canonical's data does not list CVE-…" (unknown); a Debian or Ubuntu container whose distribution's data does not list the CVE gets no match at all, so the search looks like "not affected" for it. Give every assessed container the same unknown, with its distribution's wording, in the answer line and the matches (`internal/server/where/cve.go`, the loop over `inContainers`: today the container's sources are filtered by `lists[distro]` and nothing is said when none is left); test for both distributions
- [ ] "unconfirmed" counts the same unit everywhere, findings or CVEs, not mixed (seen in the demo on
      2026-12-20: the watchlist shows the KEV CVE "unconfirmed on 3 hosts" next to counts of
      findings)
- [ ] Small UI items (seen in the demo on 2026-12-20), (b) and (d) in v0.1 (the start page), (a) and
      (c) moved to "Later" on 2026-12-22: (b) overview: the headline says what it counts
      ("6 P0 alerts on 3 hosts"); (d) the overview counts the hosts whose inventory is stale (the
      host list and the host page already say "inventory stale" per host); (e) take Actions, Journal and
      Feeds out of the web UI's menu until their pages exist (today they are listed but not
      clickable, `web/src/App.tsx`; requested 2026-12-22)

- [x] An upload must never be lost after its retries (from ADR 0013 step 2b, in v0.1 on 2026-12-21:
      data loss). Seen in the M4 step 2 acceptance (2026-12-16, reference VM, all 1,000 uploads at
      once): 999 stored, **1 refused on every attempt** (M3a: all 1,000 stored), 387 retried,
      upload p50 15 s (M3a 5.1 s), full rematch 45 s (M3a 19 s). Container package matching (step
      2.5) makes each upload heavier. Spread over 15 minutes (the realistic case) was not measured
      that time: measure both again
      *Cause found 2026-12-21 (not the #137 bug, which answers 409): the refusal was a `503` from
      `admitIngest` (no ingest slot within 15 s). A `Retry-After` time reserves no slot: first
      attempts that arrive meanwhile queue before the returning upload, which can again wait 15 s,
      five times. Simulated with the run's parameters (1,000 hosts, concurrency 64, 4 slots, 5
      attempts, 2.2 s mean ingest): 1–2 of 1,000 refused on every attempt over 8 seeds (VM: 1);
      with returning retries queued first, 0 lost. Test code in the description of PR #139. Not
      visible in Provenum: `postSnapshot` returns at `admitIngest` before `RecordScan` and
      `CollectFailed` (`internal/server/api/upload.go`), so there is no failed run and no coverage
      failure; the server logs it at debug level only; the host turns "inventory stale" only after
      `asset_stale_after` (24 h) without any upload, which the next upload 15 minutes later prevents.
      So it stays in v0.1, as its own PR. [hosts.md](hosts.md) claims "delays their data but loses
      nothing": correct it with the fix*
      *Done 2026-12-21 ([server.md](server.md), [hosts.md](hosts.md#upload-hosts)): `ingestGate`
      has two queues; a host refused within its `Retry-After` plus a minute goes before first
      attempts. The host comes from the ingest token, so curl's identical retries need nothing new.
      A refusal is logged as a warning with the host's name (never the token), and its `503` says
      "not stored, retry after N seconds". `TestNoUploadRefusedOnEveryAttempt`
      runs the run above through the gate in simulated time: 0 lost over 8 seeds (0 over 100, also
      with 3 s per ingest); with one queue 1–2 per seed, the numbers of the #139 simulation on the
      old code. Retries rise (565–697 against 377–427): first attempts are refused more often and
      come back. The Ansible role's upload unit had no `--retry` at all, so every 503 lost the
      upload: now `--retry 5`, as in hosts.md. A finally refused upload is not silent on the host:
      curl exits 22 and the unit fails. The next upload is a complete snapshot; only the states the
      lost one alone showed are missing (hosts.md). Measuring uploads at once and spread over 15
      minutes again belongs to the VM round below*
- [x] The age of the apt lists is the newest list of any suite of the release (`aptIssues`), so a
      security mirror that stands still next to fresh lists is not reported, and pending updates
      can read "up to date" (found 2026-12-21 by reading the code). In v0.1 (decided 2026-12-21):
      reproduce it with a test first, then fix it *Done 2026-12-21 ([findings.md](findings.md)):
      measured in `debian:12` and `ubuntu:24.04` after `apt update`: the age is the list file's
      mtime, which apt sets to the server's `Last-Modified`, so it says when the list's content last
      changed, not when `apt update` ran (main 163 days on bookworm, 2.7 years on noble; updates
      500 days on bookworm, under an hour on noble; security 4–5 hours). The security suites change
      every few days (DSAs: 75 days with one in the 90 days before 2026-12-21, largest gap 3 days;
      USNs for 24.04: largest gap 3 days from 11 to 21 Dec). Rule: the newest list of the security
      suite on its own, older than 7 days (or `apt_lists_max_age` if longer) while other lists are
      newer, is "security lists N days old" in the pending updates and a cause of "refresh package
      lists" ("bookworm-security lists N days old"); main as before. `Valid-Until` is no better
      signal: only Debian's security suite has one (7 days, the reason for the 7 days), Ubuntu's
      have none. Without a security suite nothing changes: the age is the newest list, and the
      missing suite is its own cause. `TestAptIssues` (new cases), `TestUbuntuSecurityListsOutdated`*
- [ ] VM round before v0.1, on the reference test VM (decided 2026-12-19, M3b added 2026-12-21): the
      acceptance of M4 step 2 again (uploads all at once and spread over 15 minutes: none refused
      on every attempt) and the acceptance of M3b, and the `ubuntu-osv` import
      measured (database size, import time with `modernc`, peak during an import; development
      machine: [benchmarks.md](benchmarks.md#ubuntu-advisory-import))

**Acceptance:** v0.1 is accepted on linux/amd64; arm64 builds are shipped as not tested (ADR 0008
amendment).

---

## After v0.1: Ansible inventory import in the web UI (requested 2026-12-22)

Before v0.2. "Add host" moved into v0.1 on 2026-12-22.

- [ ] Ansible inventory import in the web UI, with name, address and port only (no variables, no
      credentials)

---

## v0.2 — Java archive inventory (ADR 0016)

[ADR 0016](adr/0016-java-archive-inventory.md) accepted 2026-12-21; the main topic of v0.2. One
item per PR; details and limits are in the ADR.

- [ ] PR 1: collector `javaarchives`: JVM detection, open descriptors, metadata, nested
      archives, limits, fuzz target
- [ ] PR 2: process path and Tomcat `webapps`, resolution inside the process's root, hostile
      symlink test
- [ ] PR 3: snapshot model and schema, ingest, storage, journal
- [ ] PR 4: `where`, watchlist entries with version ranges, Assets view, Maven version
      comparison. A package-owned match that Debian lists as fixed raises no P1; it is shown as
      "range matches · fixed by Debian" (decided 2026-12-21, ADR 0016 amendment). A watchlist
      entry of kind `artifact` takes an optional `--cve`, which is how a fix Debian lists is
      found. Without a CVE the match stays P1, with the note "Debian status not checked: add the
      CVE to the entry" (decided 2026-12-21)
- [ ] PR 5: acceptance on a test VM (the cases listed in the ADR)

---

## Alpine containers (after the Java archive inventory; ADR 0018; version open)

[ADR 0018](adr/0018-alpine-containers.md) accepted 2026-12-21: containers only (hosts stay under
"Later"), data from Alpine's secdb (CC BY-SA 4.0, credited in the UI), about three PRs. Third in
the order (decided 2026-12-21): after the Java archive inventory, before the exposure signal.

- [x] ADR 0018 decided (2026-12-21)
- [ ] PR 1: collector: apk database and release in containers, fixtures, fuzz target
- [ ] PR 2: secdb feed and apk version comparison
- [ ] PR 3: matching, image actions, watchlist, `where`, UI ("end of life" for branches out of
      support, secdb in the data sources), docs

**Acceptance:** in ADR 0018.

---

## Exposure signal within alerts (after Alpine containers; ADR 0017)

[ADR 0017](adr/0017-exposure-signal.md) accepted 2026-12-19: only the order of the targets within
one alert, never an alert's class, priority or visibility; UDP included; `unknown` before
`loopback`. Fourth in the order (decided 2026-12-21): not part of v0.1.

- [x] ADR 0017 decided (2026-12-19)
- [ ] Collector `listeners` (`/proc/net/{tcp,tcp6,udp,udp6}`, sockets attributed through
      `/proc/<pid>/fd` in the `procmaps` pass), with tests on a fake `/proc`; runtime measured with
      120 containers. The process → package attribution (libraries from `/proc/<pid>/maps`) is the
      one `procmaps` builds and the M3b restart gap uses: one attribution, not two (built in M3b
      PR 6: `collect.ProcMapsResult.Processes`, see the ADR 0017 note)
- [ ] Container port bindings and network mode from the Engine API's inspect (format checked,
      real anonymised response shown before committing)
- [ ] Exposure per alert target at levels 2 and 3 in API, CLI and UI, always marked as an
      approximation; `unknown` for snapshots without the collector

---

## M5 — Container registries and versions (after v0.2; version open)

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

- arm64 tested and supported: not in v0.1 because it cannot be tested on the x86 (CPX) test VMs;
  the builds are shipped as not tested. The run on real hardware (ADR 0008): an arm64 target in SSH installed mode (arm64 `.deb` via the role) and in
  temporary mode with `/tmp` noexec, steps 2–4 of `tools/testvm/hetzner/ACCEPTANCE.md`; the
  arm64 server package installed, initialised and started, with login and one scan
- A last success in the future still counts as fresh (left open 2026-12-21): `Status` and the EOL and
  data-source staleness checks report such data as stale late by the size of the clock step, where
  no fetch corrects it: offline installations (a bundle with the same data does not replace the
  later time) and while fetches fail (the failure itself shows)
- Scan schedule and daily rematch follow the wall clock after a pause of the machine (standby, a paused VM): `sleepUntil` in `internal/server/scan` and the day timer in `internal/server/match` wait with monotonic timers, which do not count the pause, so due scans run that much later instead of right after the pause. Wait in short steps (as the feed scheduler's minute ticker does) and compare with the wall clock; test with a fake clock that jumps *Found 2026-12-11: the demo on WSL showed "last scan 2 h ago" after the laptop slept; the server had run throughout*
  *Later (decided 2026-12-21): the host list and the host page show each host's last scan
  and "inventory stale", the overview when the actions were updated*
- `aptsources` dominates the collector runtime (M1 open point, 2026-12-03: 1.4–1.9 s with 50 containers, 2.6 s with 120) because it reads every apt list in full on each run. Candidate fix: cache the parsed result per list, keyed by file size and mtime (lists change only on `apt-get update`). The container chain (`containers.docker` → `containerpkgs`, about 2.3 s with 120 containers) scales linearly with running containers; measure both again with a fix
- "Fix package sources" instead of "Refresh package lists" when refreshing cannot help (seen on the M3a snapshot host, 2026-12-13; kept as an item of its own on 2026-12-13): package lists fetched today whose `Release` date is 195 days old (a frozen mirror or snapshot) still say "Refresh package lists". Name the cause with the reason (the age of the `Release` date), at level 2 the affected suites, never URIs
  *Later (decided 2026-12-21): only the advice is wrong; such lists count as outdated, so it leads
  neither to "up to date" nor to "not affected"*
- ADR 0013 step 2b (moved from "before v0.1" to "Later" on 2026-12-21: an internal rebuild the web
  UI does not need; its one point that can lose data is a v0.1 item above). Its sub-item "rows kept
  for a restart" is done (2026-12-20, #126). What is left: asset sources, the join of installed
  versions with the shared assessments, the history (asset and assessment events), the finding keys
  (asset, ecosystem, source, advisory) in the API and the migration
  ([ADR 0013](adr/0013-shared-assessments.md), amendment); steps 3 (incremental rematch) and 4
  (rest of the SQL aggregation), if a measurement still needs them; measured with loadgen before
  and after (1,000 hosts, same targets as step 2a)
- Full level 3 evidence view (panels with advisories, exact versions, finding state history): not
  in v0.1 because the CLI shows the evidence
- The `image-rebuild` of variant `ubuntu-pro` shows its CVE IDs directly (decided 2026-12-21: the
  minimum instead of the evidence view; moved from v0.1 on 2026-12-22)
- Small UI items (a) and (c) (seen in the demo on 2026-12-20, moved from v0.1 on 2026-12-22): (a)
  host page: drop the "Open actions" fact, the split into alerts and planned below says it; (c)
  "CVEs" instead of "advisories" in the pending updates table, as elsewhere
- A command that changes the stored user of a single host (`provenum hosts set-user HOST USER`,
  journaled and audited): today only `hosts import --ansible FILE --user …` with an inventory that
  lists the host does it ([hosts.md](hosts.md#hosts-set-up-with-the-user-provenum)) (requested
  2026-12-22)
- Setup command: install `provenum-collect` too (a download with a pinned SHA256 needs internet on
  the target and a release; the server installing it needs a new mechanism), and a command for the
  CLI that prints it (`provenum ssh-key` prints only the key) (ADR 0019, 2026-12-22)
- To decide (found 2026-12-21, moved from v0.1 on 2026-12-22): the general rule (`apt_lists_max_age`,
  default 48 hours) can be a false "refresh package lists" on Debian. On bookworm the security
  list is the newest list (main and updates change rarely), and the mtime is the server's
  `Last-Modified`: after a quiet DSA gap of 3 days (3 times in the 90 days before 2026-12-21),
  a host that ran `apt update` minutes before reads "apt lists 2 days old". The `Date` of the
  security and updates suites' InRelease was hours old in both containers, also where the
  content had not changed for 500 days (bookworm-updates); it may be the better signal for
  "the mirror is alive" (collected as `release_date`, not used for the age yet)
- RHEL family (Rocky, Alma, RHEL) and Alpine hosts (Alpine containers: ADR 0018); Podman rootless. Their pending updates (dnf, apk) with the cause of outdated metadata from their own package manager, never "apt lists" (decided 2026-12-19, ROADMAP M4 2.3)
- One mechanism for paths inside a container: `os.Root` with own symlink resolution
  (`containerpkgs`, apk, ADR 0018) and `openat2` with `RESOLVE_IN_ROOT` (ADR 0016) merged
  (decided 2026-12-21)
- Postgres backend; OIDC login; RBAC by label
- Compliance evidence export (journal + actions over time)
- OS release upgrade assistant (e.g. Debian 11 → 12 readiness report)
- Helm chart and Kubernetes inventory (requested 2026-12-22; needs its own ADR first)
- Language-package scanning; plugin interface
- Docker image for arm64 (with arm64 testing above); the image is linux/amd64 only (2026-12-22)
- Notifications (Matrix/Slack, webhooks) for new P0 actions
- Signed offline bundles: the exporting server signs a bundle with its own key, and an offline server accepts only bundles signed by keys it was given (decided 2026-12-07). Today's SHA-256 sums detect damage, not a rewritten manifest
- Fuzz target for the Debian version comparison in the matcher (epoch, tilde, backports suffixes such as `~bpo12+1`, `+deb12u5`, `~deb12u1`) (requested 2026-12-19, no milestone)
- Livepatch coverage from Canonical's LSN data: a kernel finding a live patch is shown to cover
  gets that as its reason, and only then may `host-reboot` leave it out (ADR 0010 amendment
  2026-12-19; until then every kernel finding keeps "Livepatch active, coverage not checked")
- Canonical's CVE tracker data (`not-affected`, `DNE` per release) as a second Ubuntu source, so
  `provenum where` can say "not affected" on Ubuntu hosts (decided 2026-12-20, M3b PR 2). Check the
  licence first. Worth it if "unknown" on Ubuntu hosts makes too much work in practice
- `listen` on a unix socket, for a TLS proxy on the same host (`insecure_http` stays for proxies elsewhere)
- Cleanup of containers whose runtime is no longer installed (collector `skipped`): today they stay as stale rows (ADR 0007). Either a command (`provenum hosts forget-containers HOST --runtime docker`, journaled as removed with the reason and audited) or a rule (drop them after the runtime was reported `skipped` for N days, journaled as removed with that reason)

## Explicitly not planned

Own vulnerability database, own scanners for every language ecosystem, AI chat inside the web UI,
SaaS / multi-tenancy, Web3 support, monitoring/logging features. Sending e-mail: Provenum sends no
e-mail at all (decided 2026-12-06); notifications go to webhooks or chat systems.
