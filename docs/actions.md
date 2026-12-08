# Actions

Actions are what Provenum tells you to do: "upgrade openssl on 41 hosts", "restart nginx.service
on web-03", "reboot db-01", "migrate 9 hosts off Debian 11". Findings ([findings.md](findings.md))
are the evidence underneath. Each action has a priority from P0 to P3 and the reasons for it.

Actions are recomputed after every match of a host, after every import of CISA KEV or EPSS, and
when a host is archived or restored.

## Showing actions

The CLI follows the levels of ARCHITECTURE §6: the queue, then an action's hosts, then the evidence.

```sh
provenum actions                          # open actions, most urgent first, with the first reasons
provenum actions --priority P0,P1         # filters: --kind package-upgrade, --host web-01
provenum actions --closed                 # closed actions (--all: open and closed)
provenum actions show a65d2f998b36        # every reason, every host: priority there, what changes, what uses it
provenum actions show a65d2f998b36 --raw  # plus the evidence of every finding
```

Every command takes `--json`. Example:

```
P1  Upgrade openssl on 2 hosts (Debian bookworm): closes CVE-2099-0042
    a65d2f998b36 · package-upgrade · web-01, web-02
    why: CVE-2099-0042: EPSS 0.42 (2026-12-07); Debian urgency: medium (1 of 2 hosts)
         CVE-2099-0042: used by nginx.service
    impact: restart after the upgrade: nginx.service
```

`show` lists each host with its own priority, what the action changes there (`libssl3 3.0.22-1~deb12u2
→ 3.0.23-1~deb12u1`) and what uses the packages ("used by nginx.service", "privileged program …
(not running)", "not in use by a running process", or why use is unknown). `--raw` adds, per
finding: the advisory, installed, fixed and candidate versions, the finding's own priority and its
basis, KEV and EPSS data with their dates, the tracker's status, the finding's history and links to
the advisory, and credits the data sources.

API (scope `read`):
- `GET /api/v1/actions`: the queue; query `status` (`open`, the default; `closed`; `all`),
  `priority` (`P0`…`P3`, repeated or comma-separated), `kind`, `host` (a host name).
- `GET /api/v1/actions/{id}`: one action with its targets; `?evidence=true` adds the findings'
  evidence and the data sources.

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

A `package-upgrade` names what it closes: "closes 3 CVEs", or "closes 2 of 3 CVEs" when the version
apt offers does not fix every open advisory of the package on its hosts. Its reasons then say why
each other one stays open: "not closed: CVE-… (no fix in Debian yet)" or "(fix not installable:
security repository not configured …)". Its impact names the services that use the package
("restart after the upgrade: nginx.service"), or "reboot needed after the upgrade" for the kernel.

### Package sources (`apt-sources`)

When apt cannot install a published fix, the finding is `fix_published` and no upgrade is possible
yet. If the cause lies in the host's package sources, the host gets one `apt-sources` action per
cause, named by its `variant`:

| Variant | Cause | Title |
|---|---|---|
| `refresh` | the apt lists are older than `apt_lists_max_age` (default 48 hours, [server.md](server.md)); the host has no lists of its release at all; or the security suite is configured but has no list | "Refresh the package lists on web-01 (apt update): apt lists 9 days old, 3 published fixes not installable" |
| `add-security` | the security suite is not configured (`/etc/apt/sources.list*`) | "Add the security repository bookworm-security on web-01: 3 published fixes not installable" |

A missing list is not a missing repository: Provenum reads the configured sources (suites only,
never URIs) to tell them apart. When it cannot (an older `provenum-collect`, an unreadable sources
file), a missing security list makes `add-security` with the reason "the security repository is
not configured, or apt update has not run since it was added".
| `enable-esm` | the fix exists only via Ubuntu Pro | with Ubuntu support (M3b) |

Its priority is the highest of the host's open `fix_published` findings: a KEV fix that apt cannot
install makes a P0 `apt-sources` action. The target lists the fixes waiting ("fixes waiting:
openssl (CVE-…), policykit-1 (CVE-…)"). Provenum cannot tell which cause blocks which fix, so with
both causes a host gets both actions, with the same findings. Once the sources are fixed, the next
scan closes the action and opens the `package-upgrade`.

A cause without a `fix_published` finding makes no action: nothing is missing. A `fix_published`
finding without one of these causes (aptsources failed, a list that could not be read, a pinned
package, a lagging mirror) makes no
action; its reason is on the finding and in the `package-upgrade` of its package ("not closed: …").

## Priority

| Priority | When |
|---|---|
| P0 | A vulnerability in CISA KEV, whether its package is in use or not (also when apt cannot install its fix yet: `apt-sources`) |
| P1 | EPSS ≥ 0.1 or Debian urgency `high`; OS release support has ended |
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

Every action lists the basis of its priority, per advisory, and what it lacks:
- `CVE-2021-4034: in CISA KEV since 2022-06-27`
- `CVE-2099-0042: EPSS 0.42 (2026-12-07); Debian urgency: medium (1 of 2 hosts)`
- `CVE-2099-0042: used by nginx.service, other processes`
- `CVE-2099-0042: not in use by a running process (P1 → P2)`
- `CVE-2099-0042: privileged program /usr/bin/sudo (setuid, setgid or capabilities): not lowered`
- `CVE-2099-0042: use unknown (procmaps failed): not lowered`
- `no CISA KEV data yet: priority without it`, `EPSS data is stale (last checked …)`

EPSS scores are shown with their date. EPSS is provided by FIRST
([www.first.org/epss](https://www.first.org/epss/)); see [feeds.md](feeds.md#credits) for all
sources.
