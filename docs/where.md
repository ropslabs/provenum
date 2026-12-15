# Where does it run? (`provenum where`)

One search over every host and its containers: by package, image, unit or process name, by
image reference or digest, or by CVE ([ADR 0015](adr/0015-inventory-first.md), section 2).
It answers "where does openssl run, in which version, is it in use, is there a fix?" and, on the
day a vulnerability matters, "which hosts are affected by CVE-…, and where is it already fixed?"

```sh
provenum where php                  # package (binary or source), image, unit or process name
provenum where openssl 3.0.15       # with a version: installed versions compared with it
provenum where 'nginx:1.27*'        # image reference, tag pattern or digest (sha256:…)
provenum where CVE-2023-44487       # per host and container: affected, fixed, … never blank
provenum where --json php           # the same answer as JSON
```

In the web UI the search field is in the header; a search has its own address
(`/where?q=openssl`), so a result can be shared. An action opened from a result has its own page
(`/actions/a65d2f998b36`), with a link back to the search. The API is
`GET /api/v1/where?q=…` (scope `read`; `version=` may be given apart), answering the JSON below.

## What is searched

| Query | Matches |
|---|---|
| a name (`php`, `openssl`, `nginx`) | installed packages whose binary or source name is the name, or the name followed by a version (`php` finds `php8.2` and `php8.4`, `postgresql` finds `postgresql-16`); systemd units with the name (`nginx` finds `nginx.service`); processes outside units with the name; images whose repository is the name (`nginx` finds `docker.io/library/nginx:1.27`) |
| a pattern (`php*`, `libssl?`) | the same, with `*` for any characters and `?` for one (at least two other characters) |
| a name and a version | as a name; each package says how its installed version compares with the version (`<`, `=`, `>`). A version without a Debian revision (`3.0.15`) is compared with the upstream part, so `3.0.15-1~deb12u1` is `=` |
| an image (`nginx:1.27*`, `ghcr.io/org/app`, `sha256:…`) | containers by image reference (Docker Hub's `docker.io/library/` is implied; no tag searched means any tag) or by image ID or repository digest |
| a CVE | the packages Debian's tracker names for it, on every host and in every container |

Packages are grouped per host or container and source package: `openssl 3.0.16-1~deb12u1
(libssl3, openssl)`.

## What each match says

```
$ provenum where openssl 3.0.15
openssl 3.0.15: 2 matches on 2 hosts · not installed on 0 hosts · unknown on 1

web-01
  openssl 3.0.16-1~deb12u1 (libssl3, openssl)  [> searched version]
      in use: nginx.service, sshd
      19 open advisories (1 in CISA KEV): fix installable for 12, no fix yet for 7
      fix installable for 12 → P1 Upgrade openssl · 2 Debian bookworm hosts: provenum actions show a65d2f998b36

web-02
  openssl 3.0.16-1~deb12u1 (libssl3)  [> searched version]
      not in use by a running process
      19 open advisories: fix installable for 12, no fix yet for 7

Unknown (never counted as not installed or not affected):
  no package list yet (dpkg has not succeeded): db-03
```

- **Where**: the host, or the host and the container (with its image).
- **What and version**: the source package and its installed version, with the binary packages;
  the image reference, unit or process name.
- **In use**: the units and processes outside containers that map the package's files
  (collector procmaps), "not in use by a running process", or "use unknown" with the reason
  (procmaps failed, or did not run as root). Inside containers the use is not recorded. A unit is in
  use when it is active, an image when its container runs.
- **Fix**: the open advisories of the package's source on that host and where they stand (fix
  installable, not installable, no fix yet, fix installed but a restart needed, unconfirmed), or
  "not assessed" with the reason (no vulnerability data for the release, container packages not
  matched yet, or "not from Debian, not assessed: from nginx (version marker ~bookworm)").
- **Origin**: a package from another repository says where it comes from ("php8.2
  8.2.36-5+debsuryorg12.1+1 from deb.sury.org"); see [Packages not from Debian](#packages-not-from-debian).
- **Action**: when an open action does what the fix summary or the CVE state says can be done,
  the phrase links to it: "fix installable for 12" to the upgrade of the package, "fix not
  installable for 1" to the host's package-source action, "restart needed" to the host's restart or
  reboot. In the CLI it follows as `→ P1 Upgrade openssl · …: provenum actions show ID`. No link
  means no open action does it: the cause is unknown (the apt sources collector failed), or the
  fix is not there yet.

Hosts without a match are counted ("not installed on 812 hosts"); hosts that cannot be told are
named under **Unknown** with the reason: never scanned, no package list yet, a package list of
an earlier release, a package list from an earlier scan (dpkg failed since), container packages
not collected.

## A CVE

```
$ provenum where CVE-2023-44487
CVE-2023-44487 · in CISA KEV since 2023-10-10 · EPSS 1.00
Action needed on 1 host: fix installable · fixed on 1 · unknown on 1
  Debian bookworm nghttp2: resolved, fixed in 1.52.0-1+deb12u1
  Debian bookworm nginx: resolved, fixed in 1.22.1-9+deb12u11
  …

web-01
  nghttp2 1.52.0-1+deb12u3 (libnghttp2-14): fixed
      fixed in 1.52.0-1+deb12u1 (Debian backport to bookworm); installed 1.52.0-1+deb12u3
      not in use by a running process
  nginx 1.22.1-9+deb12u9 (nginx, nginx-common): affected, fix installable
      installed 1.22.1-9+deb12u9, fixed in 1.22.1-9+deb12u11; apt offers 1.22.1-9+deb12u12
      in use: nginx.service
      affected, fix installable → P0 Upgrade nginx · web-01: provenum actions show a6c40199a29b
```

The line under the CVE answers "do I have to act?" without reading the hosts. Each host and each
container counts once, with its most urgent state, so a host with one fixed and one unknown package
counts as unknown:

- **Action needed on N hosts**: some are affected, or fixed but need a restart or reboot. With one
  state it is named ("Action needed on 2 hosts: fix installable"), with several each is counted.
  Without a fix it needs action only when the CVE is in CISA KEV or the finding is on the
  watchlist: "mitigate (no fix yet)", and the match says why ("mitigate: in CISA KEV").
- **No fix yet on N hosts**: affected, without a fix, neither in KEV nor watched. It is neither
  "action needed" nor "no action needed", so an old, unimportant CVE (nginx CVE-2009-4487) does not
  turn the answer red: amber in the UI.
- **No action needed**: the rest is not affected, fixed or not installed ("No action needed: not
  affected on 1, fixed on 1").
- **Unknown and unconfirmed are always named on their own** ("· unknown on 1"), never counted as no
  action needed. When nothing else is known: "Cannot tell yet: unknown on 3". In the UI the line
  is red when action is needed, green when no action is needed and nothing is unknown, amber
  otherwise.

Per host and container, each of the CVE's packages that is installed gets one state:

| State | Meaning |
|---|---|
| affected, fix installable | the installed version is below Debian's fixed version, and apt offers the fix |
| affected, fix not installable | the fixed version is published, but not in the host's package sources (with the cause) |
| affected, fixed in Debian: pull or rebuild the image | a container's package is below Debian's fixed version: pulling or rebuilding the image brings the fix (container packages are not upgraded in place; whether a newer image exists is not known before ROADMAP M5; no action yet, ROADMAP M3b) |
| affected, no fix yet | Debian lists the package as vulnerable without a fix |
| fixed | every installed binary package has Debian's fixed version or newer. When the fix is a Debian update of the release (a version with `+deb12u5` or `~deb12u1`), it says "Debian backport to bookworm": the fix was applied to the release's version, so compare with Debian's version, never with upstream's |
| fixed, restart needed | the fix is installed, but a running process still uses the old files |
| fixed, reboot needed | the fixed kernel is installed, not running yet |
| not affected per Debian | the tracker lists the release as never affected |
| unconfirmed | Provenum cannot decide reliably (Debian has not determined it, unimportant but in KEV, …), with the reason ([findings.md](findings.md)) |
| unknown | no advisory data for the release (Ubuntu, a release not imported), the running kernel not matched, not matched yet, a container not assessed (its packages not collected, not Debian, its release not imported): **never shown as not affected** |
| not from Debian | every installed package of the source is from another repository (PGDG, nginx.org, …): Debian's fixed versions do not apply to it, not assessed. Named on its own in the answer ("not from Debian (not assessed) on 1"), never as no action needed |
| Debian backports | every installed package of the source is from Debian's backports (`~bpo12`): neither the release's data nor Debian's security support covers them, not assessed. Named on its own ("Debian backports (no security support, not assessed) on 1") |

Hosts where none of the CVE's packages is installed are counted as "not installed". That count
needs Debian's data for the host's release: a host without it (Ubuntu so far) is named as unknown
instead. A CVE Debian's tracker does not list is unknown on every host.

## What the search cannot see

The answer names these limits each time:

- Libraries copied into an application (a `log4j-core-*.jar`) are not seen: the search finds the
  image or the process by name only (an inventory of the archives Java processes have open is
  proposed in [ADR 0016](adr/0016-java-archive-inventory.md)).
- A package from another repository (PGDG, nginx.org, packages.sury.org) is told by its version:
  a marker such as `pgdg` or `~bookworm`, or a version newer than Debian's. One with neither is
  taken as Debian's ([below](#packages-not-from-debian)).
- Container packages are matched for Debian-based images; their use inside the container is not
  recorded, and no action is created for them yet (ROADMAP M3b): a fix in Debian comes with
  pulling or rebuilding the image. A running container with a finding in CISA KEV or on the
  watchlist (its CVE, its package, or the container's image) is a container alert
  ([actions.md](actions.md#container-alerts)).
- Versions of software that is not a package (the `php` image's PHP) come with image metadata
  (ROADMAP M4 step 2.6).

## Containers

The packages of a Debian-based container are matched like a host's, with the release of the
container's own os-release (a bookworm container on a trixie or Ubuntu host is matched against
bookworm), in their own scope: a container's findings never count for its host, and an action
never mixes them. What differs:

- A fix is "fixed in Debian: pull or rebuild the image": container packages are not upgraded in
  place, pulling or rebuilding the image brings it. Whether a newer image exists is not known
  before ROADMAP M5. Actions for containers (`image-refresh`, `image-rebuild`) come with
  ROADMAP M3b; until then a container's findings appear in the search, and a running container
  with a finding in CISA KEV (P0) or on the watchlist (P1) is a container alert on the summary
  ([actions.md](actions.md#container-alerts)).
- The origin of a package is told by its version only (the lists are usually deleted in images):
  nginx.org's `nginx` in the `nginx` image and PGDG's `postgresql-*` in the `postgres` image are
  "not from Debian".
- The use of a package inside a container is not recorded.
- A container that is not assessed (its packages not collected, not Debian, its release not
  imported) is "unknown" and keeps its findings: unknown is not absent. The findings of a container
  that is gone close ("container removed").

## Packages not from Debian

Official images and many hosts install packages from other repositories: PostgreSQL from PGDG,
nginx from nginx.org, PHP from packages.sury.org, Docker from Docker's repository. Their versions
are not Debian's, so comparing them with Debian's fixed versions could say "fixed" where Debian's
data does not apply ([ADR 0015](adr/0015-inventory-first.md), section 2). The matcher leaves them
out: they get no finding, an open finding of such a package closes ("from nginx (version marker
~bookworm): not from Debian, not assessed with Debian's data"), and the search shows them as "not
from Debian". Kernel packages are left out of this: the running kernel is matched on its own.

A package is not from Debian when

- its version carries the marker of another repository: `pgdg` (apt.postgresql.org),
  `debsuryorg` or `+0~…+debian12~1.gbp` (deb.sury.org), `nodesource`, `~debian.12~bookworm`
  (download.docker.com), or a `~bookworm` suffix (nginx.org and many vendors); or
- its source version is newer than Debian's newest version of the source in the release (the
  tracker's versions of the release and its security suite), it carries no Debian stable update
  marker (`+deb12u3`, `~deb12u1`: stable and security updates always carry one, so `tzdata` from
  bookworm-updates stays Debian's), and no Debian list of the host offers exactly that version:
  the tracker can lag behind a new security update, which stays Debian's.

**Debian's backports** (`~bpo12`, lists with the Origin "Debian Backports") are an origin of their
own: "Debian backports (no security support)". They are Debian's, but neither the release's data
nor Debian's security support covers them, so they are not assessed either: no finding, the CVE
state "Debian backports", "from Debian backports (no security support)" in the search and the
package list. The marker is checked before the update markers, which backports can carry too
(`curl 8.14.1-2+deb13u2~bpo13+1`).

The apt lists that hold the installed version name the repository (the `Origin` of their Release
file, never the URI); without them a known marker names it, otherwise "another repository".

The lists alone never make a package "not from Debian": a company mirror of Debian may publish its
own `Origin`, and taking that as "not from Debian" would hide every finding of its hosts. A list
counts as the distribution's when its `Origin` starts with "Debian" or is empty, or when it holds a
version of at least a quarter of the installed packages (and of 20): a mirror holds nearly all of
them, another repository a few. When the installed version is offered only by the lists of another
repository and nothing in the version tells, the origin **cannot be told**: Debian's data may or
may not apply, so the package's findings are `unconfirmed` ("origin unknown: libzip4 1.9.2-1 is
offered only by the package lists of Example Vendor, …") and never "fixed": its fixes do not close
a finding. In containers (no lists) and on hosts whose lists do not hold the installed version, a
package with neither a marker nor a version newer than Debian's is taken as Debian's: this is
named under the limits of every answer.

The host's package list (`GET /api/v1/hosts/{name}/packages`, the host page) shows the origin of
each such package (`origin`, `origin_basis`); `provenum where` appends "from REPOSITORY".

## How it works

The search reads the stored inventory (packages, units, containers), the latest match of each host
(findings, and what uses which package), and the current tracker, KEV and EPSS data; it collects
nothing and runs nothing on the hosts. What uses a package comes from the latest snapshot's
procmaps section: the matcher records it with each match (table `package_users`), and matches
every host when the server starts. Archived hosts are left out.

## JSON

```json
{
  "query": "openssl 3.0.15", "kind": "name", "version": "3.0.15",
  "matches": [{
    "host": "web-01", "what": "package", "name": "openssl", "version": "3.0.16-1~deb12u1",
    "source": "openssl", "packages": [{"name": "libssl3", "version": "3.0.16-1~deb12u1"}],
    "compare": ">", "in_use": "yes", "used_by": ["nginx.service", "sshd"],
    "fix": "19 open advisories (1 in CISA KEV): fix installable for 12, no fix yet for 7"
  }],
  "hosts": 3, "not_installed": 0,
  "unknown": [{"reason": "no package list yet (dpkg has not succeeded)", "where": ["db-03"]}],
  "limits": ["…"]
}
```

A CVE search adds `"cve": {"id", "kev": {"date_added", "ransomware", "name"}, "epss": {"score",
"percentile"}, "debian": [{"release", "source", "status", "fixed_version", "urgency"}]}` and
`"answer": {"level", "text"}` (level `action`; `no_fix`: no action needed, but no fix yet
somewhere; `open`: no action needed where known, but something is unknown or unconfirmed; or
`none`), and each match carries `state` and `detail`, and `"mitigate": true` when it has no fix but is in KEV or
watched. A match with
an open action for it has `"actions": [{"for", "id", "title", "priority"}]`, where `for` is the
phrase of `fix` or the `state` it belongs to. A package not from Debian has `origin` and
`origin_basis` in `packages`, and `origin_kind` (`other`, or `backports` for Debian's backports). A container match has `container` and `image`. `in_use` is
`yes`, `no` or `unknown`, with `use_note` for the last two.
