# Where does it run? (`provenum where`)

One search over every host and its containers: by package, image, unit or process name, by
image reference or digest, or by CVE ([ADR 0015](adr/0015-inventory-first.md), section 2).
It answers "where does openssl run, in which version, is it in use, is there a fix?" and, on the
day a vulnerability matters, "which hosts are affected by CVE-…, and where is it already fixed?"

```sh
provenum where php                  # package (binary or source), image, unit or process name
provenum where openssl 3.0.15       # with a version: installed versions compared with it
provenum where php '<8.3.11'        # with a range: in it or not, per host and container
provenum where java '>=21,<21.0.6'  # bounds separated by a comma (quote the range for the shell)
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
| a name (`php`, `openssl`, `nginx`) | installed packages whose binary or source name is the name, or the name followed by a version (`php` finds `php8.2` and `php8.4`, `postgresql` finds `postgresql-16`), either with `t64` appended, the name Debian 13 and Ubuntu 24.04 gave the libraries of the 64-bit time_t transition (`libssl3` finds `libssl3t64`); systemd units with the name (`nginx` finds `nginx.service`); processes outside units with the name; images whose repository is the name (`nginx` finds `docker.io/library/nginx:1.27`) |
| a pattern (`php*`, `libssl?`) | the same, with `*` for any characters and `?` for one (at least two other characters) |
| a name and a version | as a name; each package says how its installed version compares with the version (`<`, `=`, `>`). A version without a Debian revision (`3.0.15`) is compared with the upstream part, so `3.0.15-1~deb12u1` is `=` |
| a name and a range (`php '<8.3.11'`, `php '>=8.1,<8.3.11'`) | as a name; each match says whether its version is in the range ([below](#version-ranges)) |
| the name of software an image declares (`php`, `node`, `java`, `python`, `tomcat`, …) | containers whose image declares its version (`PHP_VERSION=8.3.11`), [below](#versions-an-image-declares) |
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
  watchlist: "mitigate (no fix yet)", and the match says why ("mitigate: in CISA KEV"). A CVE in
  KEV that Debian rates unimportant and has no fix for is `unconfirmed` instead ("KEV listed, Debian
  rates unimportant (likely not the affected configuration)"), as the summary counts it: Debian
  assigns unimportant when its package is not the affected configuration (CVE-2026-123158 in
  OpenSSH).
- **No fix yet on N hosts**: affected, without a fix, neither in KEV nor watched. It is neither
  "action needed" nor "no action needed", so an old, unimportant CVE (nginx CVE-2009-4487) does not
  turn the answer red: amber in the UI.
- **No action needed on N hosts**: the rest is not affected, fixed or not installed ("No action
  needed on 5 hosts: not affected on 1, fixed on 1, not installed on 3"; with one state "No action
  needed on 2 hosts: not installed"). The count is the hosts and containers the statement covers,
  never the whole fleet while some are unknown: "No action needed on 3 hosts: not installed ·
  unknown on 1 · declared by images (not assessed) on 1 container".
- **Unknown and unconfirmed are always named on their own** ("· unknown on 1"), never counted as no
  action needed. When nothing else is known: "Cannot tell yet: unknown on 3". In the UI the line
  is red when action is needed, green when no action is needed and nothing is unknown, amber
  otherwise.

**In the web UI, red is for action needed only.** Below the answer, the matches that need action
come first, from every host and container: **"Affected and running"**, a card highlighted in red,
holds those a running process uses, those whose use is unknown (containers, a host without
`procmaps`: unknown is not absent) and those still running the old code (restart or reboot
needed); **"Affected, not running"**, in orange, those no running process uses. The other matches
follow per host and container, without red: fixed green, not affected grey, no fix yet,
unconfirmed and unknown amber. A match a running process uses carries a **RUNNING** badge, in every
search. CISA KEV is named in the CVE's header, not in red.

Per host and container, each of the CVE's packages that is installed gets one state:

| State | Meaning |
|---|---|
| affected, fix installable | the installed version is below Debian's fixed version, and apt offers the fix |
| affected, fix not installable | the fixed version is published, but not in the host's package sources (with the cause) |
| affected, fixed in Debian: pull or rebuild the image | a container's package is below Debian's fixed version: pulling or rebuilding the image brings the fix (container packages are not upgraded in place; whether a newer image exists is not known before ROADMAP M5; no action yet, ROADMAP M3b) |
| affected, fixed in Ubuntu: pull or rebuild the image | the same in an Ubuntu container, below Ubuntu's fixed version. A fix only Ubuntu Pro has is in no public image: "affected, no fix yet" with the reason ("fix only via Ubuntu Pro (ESM): not in the public images; only an image built with Ubuntu Pro attached has it") |
| affected, no fix yet | Debian lists the package as vulnerable without a fix |
| fixed | every installed binary package has Debian's fixed version or newer. When the fix is a Debian update of the release (a version with `+deb12u5` or `~deb12u1`), it says "Debian backport to bookworm": the fix was applied to the release's version, so compare with Debian's version, never with upstream's. On Ubuntu, an Ubuntu update (`0ubuntu3.6`) says "Ubuntu backport to 24.04", a fix only Ubuntu Pro has "Ubuntu Pro, ESM" |
| fixed, restart needed | the fix is installed, but a running process still uses the old files |
| fixed, reboot needed | the fixed kernel is installed, not running yet |
| not affected per Debian | the tracker lists the release as never affected |
| unconfirmed | Provenum cannot decide reliably (Debian has not determined it, unimportant but in KEV, …), with the reason ([findings.md](findings.md)) |
| unknown | no advisory data for the release (a release not imported, Canonical's data not loaded), the running kernel not matched, not matched yet, a container not assessed (its packages not collected, not Debian, its release not imported); on Ubuntu also a source Canonical lists for the CVE, but not in the host's release, and a kernel CVE that does not list the running kernel's variant in the host's release (its data leaves out both "not affected" and "not checked"): **never shown as not affected** |
| not from Debian | every installed package of the source is from another repository (PGDG, nginx.org, …): Debian's fixed versions do not apply to it, not assessed. Named on its own in the answer ("not from Debian (not assessed) on 1"), never as no action needed |
| Debian backports | every installed package of the source is from Debian's backports (`~bpo12`): neither the release's data nor Debian's security support covers them, not assessed. Named on its own ("Debian backports (no security support, not assessed) on 1") |
| not from Ubuntu, Ubuntu backports | the same on an Ubuntu host ([findings.md](findings.md#ubuntu-hosts)) |

Each host is answered with its distribution's data: a Debian host with Debian's tracker, an Ubuntu
host with Canonical's data (the header lists the rows of both). Hosts where none of the packages
their distribution names for the CVE is installed are counted as "not installed". That count needs
the data for the host's release: a host without it is named as unknown instead. A CVE its
distribution's data does not list is unknown on the host ("Canonical's data does not list
CVE-…"), never "not installed". A container is answered with its own distribution's data in the
same way: a Debian or Ubuntu container whose release the data imported is unknown with the same
wording ("Debian's tracker does not list CVE-…") whatever packages it holds, in the answer line
and the list of unknowns of the API, `provenum where` and the web UI. A kernel CVE Canonical lists
is not unknown in an Ubuntu container: a container runs the host's kernel. A kernel CVE Canonical lists is answered on Ubuntu hosts by the
running kernel's variant ([findings.md](findings.md#ubuntu-hosts)): the host's open finding,
"fixed" by the running build, or unknown when the CVE does not list the variant in the host's
release ("Canonical's data lists other kernel variants for this CVE, but not linux in 24.04"),
never "not installed".

**A kernel CVE** (Debian source `linux` or `linux-6.12`) is answered from the running kernel of
each host alone, as the matcher compares it ([ADR 0010](adr/0010-finding-states-priority-kernel.md)): one line per host
with the running kernel's version and image package, in use by the running kernel. "fixed" needs
the build of the running kernel (`uname -v` ends with Debian's package version); when only the
image package's version is known, a version at or above the fix is unknown, since an in-place
upgrade may have raised it above the running build. Other packages of the kernel's source say
nothing about the kernel: `linux-libc-dev` (headers for building programs), an installed image
that does not run, and every kernel package in a container (a container runs the host's kernel).
A host whose running kernel cannot be assessed is unknown, never "not installed", with the reason:
"no Debian kernel package" (a container or WSL used as a host, a custom kernel), "kernel not
from Debian", "kernel unknown" (the kernel collector failed). Every host runs a kernel, so only a
host whose running kernel is of another source than the CVE names counts as "not installed".

## What the search cannot see

The answer names these limits each time:

- Libraries copied into an application (a `log4j-core-*.jar`) are not seen: the search finds the
  image or the process by name only (an inventory of the archives Java processes have open is
  proposed in [ADR 0016](adr/0016-java-archive-inventory.md)).
- A package from another repository (PGDG, nginx.org, packages.sury.org) is told by its version:
  a marker such as `pgdg` or `~bookworm`, or a version newer than Debian's. One with neither is
  taken as Debian's ([below](#packages-not-from-debian)).
- Container packages are matched for Debian- and Ubuntu-based images; their use inside the
  container is not recorded. A fix in the distribution comes with pulling or rebuilding the image:
  an image action ([actions.md](actions.md#images-image-refresh-image-rebuild)). A running container
  with a finding in CISA KEV or on the watchlist (its CVE, its package, or the container's image)
  that no image fixes is a container alert ([actions.md](actions.md#container-alerts)).
- Software an image builds from source or installs from its own repository (the `php` image's
  PHP) is known only by the version the image declares: not confirmed by the distributor, and no
  advisory is matched against it ([below](#versions-an-image-declares)). A CVE search does not find
  it: search its name with a range (`php '<8.3.11'`).

## Version ranges

On the day a vulnerability matters the question is "where does a version below the fixed one
run?": `provenum where php '<8.3.11'`. A range is one or more bounds, each an operator (`<`,
`<=`, `>`, `>=`, `=`) and a version, separated by a comma or a space (`'>=8.1,<8.3.11'`,
`'>=8.1 <8.3.11'`); quote it, or the shell reads `<` as a redirection. The first line of the answer
counts per host and container:

```
$ provenum where php '<8.3.40'
In range on 1 host and 1 container · outside the range on 1 host
php <8.3.40: 3 matches on 3 hosts · not installed on 1 host · unknown on 0

demo-debian12
  php8.2 8.2.33-1~deb12u1 (php8.2-cli, php8.2-common, php8.2-opcache, php8.2-readline)  [in range]
      …
demo-debian13
  php8.4 8.4.24-1~deb13u1 (php8.4-cli, php8.4-common, php8.4-opcache, php8.4-readline)  [outside the range]
      …
demo-docker / container app (php:8.3.37-apache)
  php 8.3.37 (declared by the image)  [in range]
      in use: container running
      image php:8.3.37-apache · base debian 13 · image sha256:bf8294f86ec4
      declared by the image (PHP_VERSION), not confirmed by the distributor: no advisory is matched against it
```

- A host or container with any match in the range counts as **in range**, otherwise with a
  version as **outside the range**.
- A match without a version that can be compared (an image found by its name that declares no
  version, a unit, a process) counts as **version not known**, never as outside: unknown is not
  absent. In the UI the line is blue when something is in range (a range says nothing about a fix,
  so it is never red), green when nothing is and nothing is unknown, amber otherwise.
- Packages compare by Debian's rules, as with one version (a bound without a Debian revision is
  compared with the upstream part). Versions an image declares compare by upstream's rules:
  release numbers (missing ones are zero, so `8.3` is `8.3.0`; for every 8.3 release write
  `'>=8.3,<8.4'`), a pre-release before its release (`8.4.0RC1`, `3.14.0a2`,
  `27.0.0-alpha.0.3`, Java's `28-ea`), and Java's build number (`21.0.5+11`) only when the
  bound has one: `jdk-21.0.5+11` is in `<21.0.6` and in `<=21.0.5`, not in `<21.0.5+11`.
  Java 8's `jdk8u432-b06`, `8u432` and `1.8.0_432` are the same version (8.0.432, build 6).
- Hosts that cannot be searched are counted as unknown, as in every search.

## Versions an image declares

Official images build PHP, Node.js, Python or Java from source, or install software from their
own repository, so no package list holds it. The image says which version it carries: an
environment variable of its configuration, or the OCI label `org.opencontainers.image.version`.
Provenum reads these from the image inspection it already does (`GET /images/{id}/json`) and keeps
only the variables below, checked against the official Dockerfiles
([testdata/imagemeta](../testdata/imagemeta/README.md)); nothing else of the environment is stored
or logged, the container's own environment is never read, and nothing runs in the container.

| Variable | Searched as | Official images |
|---|---|---|
| `PHP_VERSION` | `php` | php |
| `NODE_VERSION` | `node`, `nodejs` | node |
| `JAVA_VERSION` | `java`, `openjdk`, `jdk`, `jre` | eclipse-temurin, tomcat (built on it), openjdk (early access) |
| `PYTHON_VERSION` | `python`, `python3` | python |
| `TOMCAT_VERSION` | `tomcat` | tomcat |
| `NGINX_VERSION` | `nginx` | nginx |
| `PG_VERSION` | `postgresql`, `postgres` | postgres (`17.10-1.pgdg12+1` on Debian is 17.10) |
| `MARIADB_VERSION` | `mariadb` | mariadb (`1:11.4.14+maria~ubu2404` is 11.4.14) |
| `MYSQL_VERSION` | `mysql` | mysql (`8.4.13.1-1.el9` is 8.4.13.1) |
| `REDIS_VERSION` | `redis` | redis |
| `HTTPD_VERSION` | `httpd`, `apache2`, `apache` | httpd |

- The variables are inherited: an image built on `php` declares the PHP it carries, under its
  own name. `amazoncorretto` declares no version, so its Java version is not known.
- The OCI version label counts only when the image's title or reference name (its first word) is
  the image's repository name (`gitea` with the title "Gitea"): labels are inherited too, and
  `ubuntu` sets the version `24.04` without a title, so every image built on it would otherwise
  declare 24.04 as its own. The label then declares the image's own software (`where gitea`).
- When the container's package list has the software (the nginx image's `nginx` from nginx.org,
  the postgres image's `postgresql-17` from PGDG), the package is shown, not the declaration:
  dpkg knows better.
- A declared version is **known, not confirmed by the distributor**: it is shown, compared and
  searched, never matched against advisories, so it makes no finding, action or alert.
- **A CVE search lists them** for the CVE's software, so that no second search is needed: after
  the matches, a section per product ("PHP declared in images", in the CLI "PHP declared in
  images (not assessed; Debian's php8.2, php8.4):"; JSON `sources` and `from`, the distributions
  whose data names them) with each container, its image, the declared
  version and whether it runs. A product belongs to a CVE when one of its names names one of the
  CVE's source packages (Debian's or Canonical's) by the rules of a name search (`php` names `php8.2`, `openjdk`
  names `openjdk-17`, `nodejs` names `nodejs`). They are not assessed: Debian's fixed versions are
  for Debian's packages, so compare the declared version with upstream's advisory. The answer
  counts them on their own, "declared by images (not assessed) on 2 containers", never as no
  action needed.
- An image found by its name without a declaration (an older collector, an image that declares
  nothing) shows no version.

The container list ([assets.md](assets.md#containers-and-images-assetscontainers)) shows what each
container's image declares.

## Containers

The packages of a Debian- or Ubuntu-based container are matched like a host's, with the
distribution and release of the container's own os-release, in their own scope: a bookworm
container on a trixie or Ubuntu host is matched against Debian's bookworm, an `ubuntu:24.04`
container on a Debian host against Canonical's data for 24.04. A container's findings never count
for its host, and an action never mixes them. What differs:

- A fix is "fixed in Debian: pull or rebuild the image" ("fixed in Ubuntu: …" in an Ubuntu
  container): container packages are not upgraded in place, pulling or rebuilding the image brings
  it. Whether a newer image exists is not known before ROADMAP M5. A running container's fixed
  findings make an image action (`image-refresh` for an upstream image, `image-rebuild` for an own
  one, [actions.md](actions.md#images-image-refresh-image-rebuild)); one with a finding in CISA KEV
  (P0) or on the watchlist (P1) that has no fix in its distribution is a container alert on the summary
  ([actions.md](actions.md#container-alerts)).
- A fix only Ubuntu Pro has (ESM) is in no public image, so pulling or rebuilding does not bring
  it: for the container there is no fix ("affected, no fix yet", with the reason "fix only via
  Ubuntu Pro (ESM): not in the public images; only an image built with Ubuntu Pro attached has
  it"). An image built with Ubuntu Pro attached has the ESM version installed, which is then
  simply fixed. A running container's such findings make an `image-rebuild` of variant
  `ubuntu-pro` ("rebuild with Ubuntu Pro, or on a newer base release",
  [actions.md](actions.md#images-image-refresh-image-rebuild)), not a container alert.
- The origin of a package is told by its version only (the lists are usually deleted in images):
  nginx.org's `nginx` in the `nginx` image and PGDG's `postgresql-*` in the `postgres` image are
  "not from Debian"; in an Ubuntu container the same markers make "not from Ubuntu".
- The kernel is the host's: kernel packages in a container (`linux-libc-dev`, an image's
  `linux-image-*`) are not matched, and a kernel CVE says nothing about a container.
- As on Ubuntu hosts, Canonical's data leaves out what is not affected and what it has not
  checked: a CVE Canonical lists for a package, but not for the container's release, is "unknown",
  never "not affected".
- The use of a package inside a container is not recorded.
- A container that is not assessed (its packages not collected, an OS Provenum does not match,
  its release not imported by its distribution's data, or that data not loaded) is "unknown" and
  keeps its findings: unknown is not absent. The findings of a container that is gone close
  ("container removed"), those of an image that moved to another release or distribution too
  ("image moved from Ubuntu 24.04 to Debian bookworm").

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
  `debsuryorg`, `+0~…+debian12~1.gbp` or `+deb.sury.org` (deb.sury.org), `nodesource` or a
  revision `ns6.3.11` (deb.nodesource.com), `~debian.12~bookworm` or `~ubuntu.24.04~noble`
  (download.docker.com), a `~bookworm` or `~noble` suffix (nginx.org and many vendors), or `~ppa1`
  (a Launchpad PPA); or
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
"percentile"}, "debian": [{"release", "source", "status", "fixed_version", "urgency"}], "ubuntu":
[{"release", "source", "pro", "fixed_version", "priority"}], "ubuntu_kernel": ["24.04"],
"not_listed": ["Canonical's data does not list it"]}` (`not_listed`: per distribution of the active
hosts, both without hosts, whose data does not list the CVE; the header shows it) and
`"answer": {"level", "text"}` (level `action`; `no_fix`: no action needed, but no fix yet
somewhere; `open`: no action needed where known, but something is unknown or unconfirmed; or
`none`), and each match carries `state` and `detail`, and `"mitigate": true` when it has no fix but is in KEV or
watched. A match with
an open action for it has `"actions": [{"for", "id", "title", "priority"}]`, where `for` is the
phrase of `fix` or the `state` it belongs to. A package match has `distribution` (`Debian`,
`Ubuntu`): what a package without an origin is from. A package not from it has `origin` and
`origin_basis` in `packages`, and `origin_kind` (`other`, or `backports` for Debian's backports). A container match has `container` and `image`. `in_use` is
`yes`, `no` or `unknown`, with `use_note` for the last two.

A search with a version range has `"version": ">=8.1,<8.3.11"` and `"range": {"level", "text", "in",
"outside", "no_version"}` (level `in`, `open`: nothing in range, but a version not known or a host
unknown, or `none`; the counts are hosts and containers), and each match with a comparable version
carries `"in_range": true` or `false`. A version an image declares is a match with `"what":
"declared"`, `name` (the software), `version` (as declared), `source` (the variable, or `label
org.opencontainers.image.version`) and `basis` ("declared by the image (PHP_VERSION), not confirmed
by the distributor: …").
