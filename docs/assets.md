# Assets view

What runs where, host by host ([ADR 0015](adr/0015-inventory-first.md), section 4; ROADMAP M4
step 2.3). The search ([where.md](where.md)) answers "where does X run?" across all hosts; the
Assets view answers "what is on this host, and what does it need?".

## Hosts (`/assets`)

One row per active host:

| Column | Meaning |
|---|---|
| Host | name and OS release |
| OS support | `supported`, `ending` (within 90 days), `ended`, `extended` (Debian ELTS sources) or `unknown`, with the end date that applies; the reason and its source (endoflife.date) on hover |
| Kernel | the running kernel; "reboot needed" when a newer one is installed or `/run/reboot-required` exists; on the host page "Livepatch active, coverage not checked" when live patches are enabled (`livepatches` in the API: kernel findings stay open, a reboot is still needed) |
| Last scan | when, and its outcome; "inventory stale" when the host has not been collected for longer than `asset_stale_after` |
| Coverage | collectors ok, or how many failed or are stale |
| Pending updates | how many packages `apt upgrade` would install, "N phased: apt upgrade may hold back" for Ubuntu's phased updates (counted, as `apt list --upgradable` lists them), "then reboot" for a kernel, "unknown" when the package lists are unknown, "unknown" with the cause when they are older than `apt_lists_max_age` (default 48 hours, at least 1 hour, set in the server configuration or `PROVENUM_APT_LISTS_MAX_AGE`, [server.md](server.md)) or missing ("apt lists 199 days old": old lists offer nothing newer), or when the security suite alone is older than 7 days while other lists are newer ("security lists 10 days old": a security mirror that stands still), "or more" with the cause when some are pending from such lists, "up to date". On every host with dpkg and apt, Ubuntu included: what `apt upgrade` installs needs no vulnerability data; "—" on a host without them (no package inventory yet) |
| Open actions | the most urgent priority, alerts (P0, P1) and planned actions (P2, P3); each count links to the host's action list filtered to it |
| What runs | running and all containers, active service units, and processes outside units that use the host's packages (procmaps, e.g. "nginx, sshd" on a host without systemd); "—" only when none of them was recorded |

A value that was not collected is "—", never zero or "none": a host without vulnerability data
(Ubuntu so far) has no "open actions: none", and a host whose systemd collector did not run has no
"0 services".

## One host (`/assets/hosts/{name}`)

- **Facts**: OS support with its reason, kernel, last scan, open actions.
- **Not known about this host**: its gaps, in short and with the technical detail.
- **Open actions on this host**, each linked to its page, without the host's name in the title
  ("Upgrade nginx", not "Upgrade nginx · web-01"). `?show=alerts` narrows the list to P0 and P1,
  `?show=planned` to P2 and P3; the address can be shared, and "show all N" removes the filter.
- **Pending updates** (level 2 of the host's routine updates): each package with installed and
  candidate version, the open advisories of its source the upgrade closes (KEV marked), and what
  to restart or whether to reboot afterwards. "Only packages with security fixes" filters. On a
  host without advisory data the security column says "unknown", never "—". With package lists
  older than `apt_lists_max_age` or missing, an empty list is "Unknown: apt lists 199 days old",
  never "up to date"; a list with packages says more may be pending. A phased update (Ubuntu) is
  listed and counted, as `apt list --upgradable` lists it, and marked "phased, 15 %": Ubuntu rolls
  it out in stages, so `apt upgrade` may hold it back on this host for now ("Not upgrading yet due
  to phasing"); whether it does depends on the host's machine ID, which Provenum does not collect.
  The same in `provenum hosts updates` ("2 pending updates (1 phased: apt upgrade may hold it
  back)").
- **Containers** (image, state, compose project, base OS, whether its packages were collected) and
  **service units** (state, owning package), and the processes running outside units.
- **Packages**, loaded on request, filtered by package or source name, with their origin: the
  host's distribution ("Debian", "Ubuntu"; `distribution` in `GET /api/v1/hosts/{name}/packages`),
  the repository of a package not from it ([where.md](where.md#packages-not-from-debian)), or
  "—" on a host not assessed.
- **Notes**: what is not known but would never raise an alert, e.g. kernel CVEs Canonical lists for
  other kernel variants only, none of them in CISA KEV, watched or above the EPSS threshold. A note
  leaves the host's state as it is and is not among the overview's coverage gaps.
- **Limited security support** (debian-security-support) and **collectors** with their last run
  and success.

The action pages link their hosts here.

## Containers and images (`/assets/containers`)

The containers of every active host, by image (reference and image ID), linked from the Assets
page and from each host's containers ([ADR 0015](adr/0015-inventory-first.md), section 1):

| Column | What it shows |
|---|---|
| Container | host and name (links to the container), compose project and service |
| State | the runtime's state (`running`, `exited`, …) |
| Base OS | the release from the container's own os-release and its support, decided like a host's from endoflife.date; a paid extended support (ELTS) is not checked in containers, so a release whose LTS ended is "unknown" there, with the reason |
| Holds | its packages, and those not from the distribution by origin (`apt.postgresql.org`, `another repository`, `Debian backports`); "packages not collected" when the collector could not read them; the versions its image declares ("declares php 8.3.37": `PHP_VERSION`, `NODE_VERSION`, `JAVA_VERSION`, …, not confirmed by the distributor, [where.md](where.md#versions-an-image-declares)) |
| Open findings | open advisories, of them fixed in the container's distribution (Debian or Ubuntu: pull or rebuild the image; API field `distribution`) and unconfirmed; "not assessed" with why (an OS Provenum does not match, no data for its release) when the container's packages are not matched: unknown, never "none". A fix only Ubuntu Pro has is in no public image and is not counted as fixed (its image action is `image-rebuild` of variant `ubuntu-pro`) |
| Action or alert | a running container's [image action](actions.md#images-image-refresh-image-rebuild) (links to it) and its [container alert](actions.md#container-alerts) (what no image fixes), P0 to P3 |

## One container (`/assets/hosts/{host}/containers/{name}`)

The image with its ID and repository digests, the base OS with the support reason, what it holds
(with the versions its image declares), where its open findings stand, its image actions and container alert, the open findings **per source package** (most
fixed in the distribution first; each links to the search, which lists the advisories), and its packages with
version, source and origin. A container is found by name or by a prefix of its ID. The container
alerts on the overview link here.

## CLI and API

```sh
provenum hosts list                      # the hosts
provenum hosts show web-01               # one host: coverage, gaps, security support
provenum hosts updates web-01            # pending updates: security fixes, restarts, reboot
provenum hosts updates web-01 --security # only those with security fixes
provenum hosts workloads web-01          # units and containers
provenum hosts packages web-01           # packages (--container NAME for a container's)
provenum containers                      # the containers by image (--host NAME for one host)
provenum containers show web-01 app      # one container: image, base OS, findings per source package
```

`GET /api/v1/containers` (scope `read`, `?host=NAME` for one host) lists the containers by image,
then host and name: `host`, `name`, `id` (short), `runtime`, `state`, `running`, `image`,
`image_id`, `repo_digests`, `compose_project`, `compose_service`, `os`, `support` (as a host's),
`collected`, `packages`, `declared` (the versions its image declares: `product`, `version`,
`source`), `not_assessed` (why its packages are not matched; absent when they are),
`origins` (`origin`, `packages`), `advisories`, `fixed`, `unconfirmed` and `alert` (`priority`,
`title`, `why`). `GET /api/v1/hosts/{name}/containers/{container}` is one container (name or ID
prefix; 409 when several match) with `sources` (`source`, `ecosystem`, `advisories`, `fixed`,
`unconfirmed`). Counts only, no advisory IDs (ADR 0014).

`GET /api/v1/hosts` and `GET /api/v1/hosts/{name}` carry, for active hosts that were matched,
`support` (`status`, `product`, `cycle`, `ends`, `reason`), `updates` (`packages`, `unknown`,
`incomplete`, `lists_outdated`, `restart`, `restart_unknown`, `reboot`, `phased`: how many of the
packages are phased updates), `counts` (`containers`, `running`,
`services`, `processes`: the processes outside units that use the host's packages; absent when
neither a workload nor a process was recorded) and `actions` (`alerts`, `planned`, `top`: the
most urgent priority, -1 for none; absent when the host was not assessed).

`GET /api/v1/hosts/{name}/updates` (scope `read`) computes the pending updates from the host's
latest snapshot:

```json
{
  "updates": [{
    "name": "libssl3", "arch": "amd64", "installed": "3.0.20-1~deb12u2", "candidate": "3.0.22-1~deb12u2",
    "source": "openssl", "advisories": ["CVE-…"], "kev": 0, "used_by": ["nginx", "sshd"]
  }],
  "security": 33, "restart": ["nginx", "sshd"], "reboot": false
}
```

`unknown` says why the candidates are unknown (the list is then empty), `security_unknown` why
the security fixes cannot be told (no advisory data for the release), `incomplete` which apt lists
could not be read, `restart_unknown` why the use of the packages is unknown. `lists_outdated`
says why apt's lists may not offer every update: the newest list of the release was older than
`apt_lists_max_age` (default 48 hours) when the snapshot was collected, the newest list of its
security suite was older than 7 days (or `apt_lists_max_age` if longer) while other lists were
newer ("security lists 10 days old"), or there is no list for the
release or its security suite ("apt lists 199 days old", the cause of "refresh package lists",
taken from the host's match state); with an empty list the pending updates are unknown, never up
to date, with packages more may be pending. `phased` on an update is the candidate's
`Phased-Update-Percentage` when it is a phased update (Ubuntu). Pins are not evaluated, as for findings.
