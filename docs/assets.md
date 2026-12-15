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
| Kernel | the running kernel; "reboot needed" when a newer one is installed or `/run/reboot-required` exists |
| Last scan | when, and its outcome; "inventory stale" when the host has not been collected for longer than `asset_stale_after` |
| Coverage | collectors ok, or how many failed or are stale |
| Pending updates | how many packages `apt upgrade` would install, "then reboot" for a kernel, "unknown" when the package lists are unknown, "up to date" |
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
  host without advisory data the security column says "unknown", never "—".
- **Containers** (image, state, compose project, base OS, whether its packages were collected) and
  **service units** (state, owning package), and the processes running outside units.
- **Packages**, loaded on request, filtered by package or source name, with their origin: "Debian",
  the repository of a package not from Debian ([where.md](where.md#packages-not-from-debian)), or
  "—" on a host not assessed.
- **Limited security support** (debian-security-support) and **collectors** with their last run
  and success.

The action pages link their hosts here.

## CLI and API

```sh
provenum hosts list                      # the hosts
provenum hosts show web-01               # one host: coverage, gaps, security support
provenum hosts updates web-01            # pending updates: security fixes, restarts, reboot
provenum hosts updates web-01 --security # only those with security fixes
provenum hosts workloads web-01          # units and containers
provenum hosts packages web-01           # packages (--container NAME for a container's)
```

`GET /api/v1/hosts` and `GET /api/v1/hosts/{name}` carry, for active hosts that were matched,
`support` (`status`, `product`, `cycle`, `ends`, `reason`), `updates` (`packages`, `unknown`,
`incomplete`, `restart`, `restart_unknown`, `reboot`), `counts` (`containers`, `running`,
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
could not be read, `restart_unknown` why the use of the packages is unknown. Pins are not
evaluated, as for findings.
