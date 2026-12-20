# ADR 0010: Finding states, unconfirmed findings, priority basis and the kernel

- Status: accepted (refines `docs/ARCHITECTURE.md` §3, §5.3 and §5.4); amended 2026-12-19
  (Livepatch, below)
- Date: 2026-12-06

## Context

M3 turns advisories into findings and actions. Several rules were open:
- When a fix counts as installable.
- What happens when Provenum cannot decide reliably.
- Where severity comes from without NVD.
- How the kernel is handled, whose fixes only take effect after a reboot.
- What happens to a finding whose advisory disappears from the feed.

## Decision

### `fix_available` and `fix_published`, the same for Debian and Ubuntu

A finding with a published fix is `fix_available` only if `aptsources` reports a candidate version
≥ the fixed version for the affected binary packages. The candidate is the highest version from a
list that apt upgrades to by default: lists with `NotAutomatic` count only with
`ButAutomaticUpgrades`.

*Corrected 2026-12-16 (M4 step 2 acceptance):* `ButAutomaticUpgrades` alone was not enough. Without
preferences apt gives a backports list (`NotAutomatic` and `ButAutomaticUpgrades`) priority 100, any
other list 500, and the installed version at least 100 (`apt_preferences(5)`); a newer version wins
only from a list whose priority is at least the installed version's. So a backports list upgrades a
package installed from there, never one whose installed version the release's lists offer. The
Hetzner Debian 12 image enables bookworm-backports: before the correction, 37 of 39 pending updates
of a fresh VM came from it, while `apt list --upgradable` listed 2. A fix that only a `NotAutomatic`
list offers says so in the reasons ("a fixed version is in bookworm-backports, which apt installs
from only on request or for packages installed from there").

Otherwise the finding is `fix_published`, with one or more reasons:
- "fix only via Ubuntu Pro": the fix exists only in a `Ubuntu:Pro:*` ecosystem.
- "security repository not configured (no source for bookworm-security)": no configured source
  of the release's security suite (`apt_sources`, collector `aptsources`).
- "bookworm-security is configured, but apt has no package list for it (apt update has not run
  since it was added)", or "no package lists for bookworm (apt update has not run, or the lists
  were removed)" (container images remove them after installing).
- "no package list for bookworm-security (the security repository is not configured, or apt update
  has not run since it was added)": the configured sources are unknown (an older collector, or a
  sources file it could not read), so Provenum does not claim either.
- "apt lists N days old": the newest list of the release is older than the configured limit,
  2 days by default.
- "package lists unknown (aptsources failed)": unknown is not absent (principle 8).
- "apt candidate unknown: 3 package lists could not be read (unsupported compression zst)": a list
  apt upgrades to by default exists but could not be read (a compression the collector does not
  support, or a damaged file); it may hold the fix, so Provenum does not claim the sources lack
  it. Also a coverage gap of the host; such a list still counts as present for `apt-sources`
  (added 2026-12-08). lz4, which Docker's Debian images use, is read since 2026-12-08.
- "candidate version not comparable": the binary package's version scheme does not match its
  source's, and the source version cannot be derived.

Advisories name source versions, apt candidates are binary versions. The candidate's source version
is derived the way the installed binary's version relates to its source version (2026-12-07): equal
(a `+bN` binNMU suffix dropped), or the binary carries an epoch its source does not have (bsdutils
`1:2.38.1-5+deb12u3` from util-linux `2.38.1-5+deb12u3`; the candidate must carry the same epoch,
which is dropped). Anything else is "candidate version not comparable".

### `unconfirmed`

`unconfirmed` is a flag next to the state, with a reason; it is not a state of its own. Unconfirmed
findings:
- create no actions;
- are counted on the summary ("4 findings unconfirmed, to review", with the causes and how many
  are in CISA KEV) and listed for review by `provenum actions --unconfirmed`, grouped by source
  package and cause (decided 2026-12-08); they are not part of any other count;
- show their reason at level 3.

Cases:
- The tracker status is `undetermined`.
- In CISA KEV, Debian urgency `unimportant` and no fix in Debian (decided 2026-12-08, see
  "KEV and `unimportant`" below): "KEV listed, Debian rates unimportant (likely not the affected
  configuration)", with the tracker link. This case is decided where KEV is joined (the actions
  and the summary), not by the matcher, so it follows each KEV import.
- The source package of a binary package cannot be determined.
- ~~A kernel finding on a host with an active livepatch (see below).~~ Replaced on 2026-12-19
  (amendment below): such a finding keeps its state, with a note.

### The source version is used as dpkg records it (corrected 2026-12-07)

The first version of this ADR and the ROADMAP said: when the `Source:` version in the dpkg database
has no epoch but the binary has one, take the epoch from the binary, or mark the finding
`unconfirmed` (the libbpf case). Checked against the archive before the matcher was built, this is
wrong:
- the source packages util-linux (`2.38.1-5+deb12u3`) and libbpf (`1.1.2-0+deb12u1`) have **no**
  epoch (sources.debian.org); only some of their binary packages have one (bsdutils `1:…`);
- the Debian Security Tracker names their fixed versions without an epoch too (util-linux
  `2.38.1-5+deb12u…`, libbpf `1.1.0-1`);
- dpkg writes the source version into `Source:` whenever it differs from the binary version, epoch
  included where the source has one (libcap2 `1:2.66-4+deb12u3` for binary `1:2.66-4+deb12u3+b1`).

A reconstructed `1:2.38.1-5+deb12u3` sorts above every fixed version of util-linux, so every
advisory of util-linux would be hidden. The matcher therefore compares the `Source:` version exactly
as dpkg recorded it, and the binary-only epoch matters only when deriving an apt candidate's source
version (above). There is no `unconfirmed` case for it.

### An advisory that leaves the feed closes a finding as `advisory_removed`, never `remediated`

Decided 2026-12-06. Advisories disappear from feeds:
- Debian replaces a `TEMP-…` ID with the CVE ID once one is assigned;
- an advisory is withdrawn or renamed;
- a source package or release is dropped from an advisory.

Provenum imports `TEMP-…` IDs as advisory IDs of their own. Rules:
- **`remediated` has one cause only:** a fresh, successful scan shows the fixed version (or
  newer) installed on the host (ARCHITECTURE §3), and, since 2026-12-07, no running process still
  maps replaced files of the source's packages (below).
- **Advisory removed:** when an accepted import no longer lists the advisory for the finding's
  source package and release, the finding is closed as `advisory_removed`. Its reason names
  what changed, for example "advisory TEMP-0000000-1A2B3C no longer in the Debian Security
  Tracker". It is never counted as fixed: not on the summary, not in the journal, not in any
  "fixed" count.
- **Only accepted imports close findings.** A failed, rejected or stale feed changes nothing
  (principle 8). An import that drops far more records than before is rejected unless an admin
  forces it (ADR 0011).
- **A whole release leaves the feed** (as bullseye did): its findings are never closed as
  `advisory_removed`. Since 2026-12-07 its last good data is kept, frozen (ADR 0011): its hosts
  are still matched against it; an advisory missing from it closes nothing, but what the host
  shows still does (the known fix installed: `remediated`; the package removed:
  `package_removed`). They get the gap "advisory data for
  bullseye is out of date: release missing from the Debian Security Tracker since …", and
  `os-migration` when its support has ended (ADR 0009). A release that was never imported, or is
  no longer configured, gets the gap "no advisory data for Debian 11". `advisory_removed` applies only while the release is still in the feed and only the
  advisory for this package is missing (decided 2026-12-06).
- **TEMP → CVE:** Provenum does not link the two IDs, because the tracker publishes no mapping.
  The CVE opens a new finding when the host is still affected, and the TEMP finding is closed as
  `advisory_removed`. A dismissal of the TEMP finding does not carry over.
- **Advisory back:** a closed `advisory_removed` finding reopens when the advisory returns for the
  same package and release.
- **Not affected after all:** when the tracker changes the release to "not affected" (fixed version
  `0`), the host did not change: the finding is closed as `advisory_removed` with its own reason
  "tracker: release not affected", so it is told apart from a withdrawn advisory ("advisory … no
  longer listed …"), and never as `remediated` (2026-12-07).

### Closing because of the host needs a successful scan (2026-12-07)

A finding closes because of the host only when the latest dpkg run succeeded; while dpkg fails, the
kept inventory may be outdated (principle 8):
- `remediated`: every installed binary package of the source has the fixed version or newer.
- `package_removed` (new closed state): no binary package of the source is installed any more.
  Removing a package removes the vulnerability but is not a fix: like `advisory_removed`, it is never
  counted as fixed. Reinstalled, the finding reopens.
- After an in-place release upgrade (bookworm → trixie), the open findings of the old release are
  closed as `package_removed` with a reason that names the upgrade ("host upgraded bookworm →
  trixie"), not just "package removed"; the new release's findings open on their own.

The matcher uses a package inventory only for the release it was taken on (decided 2026-12-07):
when the host's OS changed since the last successful dpkg run (an in-place upgrade, dpkg failing
since), the host is `no_inventory` and nothing is matched or closed until dpkg succeeds again.

Archived hosts are not matched: their findings stay as they were until the host is restored.

### Fixed on disk, old code still running: restart before `remediated` (decided 2026-12-07)

As with the kernel, a fix on disk does not help a process that loaded the old files. A finding
(library or program) is `remediated` only when the fix is installed **and** no running process
still maps deleted files of a binary package of its source (`procmaps`, `restart_needed[]` of the
latest snapshot):
- Until then it stays open as `fix_available` with the reason "fixed version … or newer installed;
  restart needed: cron.service, bash (pid 900)" and the targets in the finding's `restart` list:
  systemd units, or "comm (pid N)" for processes outside a unit. This leads to `service-restart`,
  not to `package-upgrade`. The finding's installed version and binaries show what is installed
  now.
- `procmaps` failed, was not collected, or could not map host processes to packages: the finding
  closes as `remediated`, with the second reason "restart state unknown (procmaps failed)" (or
  "… not collected", "… host processes could not be mapped to packages").
- Only findings that were open stay open for a restart. A fix that is already installed at the
  first scan opens nothing: which advisories the running old code has is not known, and every
  past advisory of the source would open (confirmed 2026-12-07 for now; see the known gap below).
  *Extended 2026-12-20 (ADR 0013 amendment, rows kept for a restart): once a scan has seen the
  version before an upgrade, the oldest version still loaded is kept, and every advisory open at
  it that the installed version fixes is open with "restart needed", also one published after the
  upgrade or closed while procmaps could not tell. The first scan still opens nothing.*
- Processes in containers are not counted for host findings: they map the container's files.
- Which version a process loaded is not known: a process that maps files replaced twice (both
  versions fixed) still counts as needing a restart.
- The `service-restart` action takes the finding's priority (a KEV fix not restarted is P0);
  restarts without a finding are P3 (with the actions).

**Known gap (2026-12-07; closed 2026-12-20, below).** A host whose fix was installed before Provenum first scanned it, with
the service not restarted since, is never warned: the old code still runs, but no finding was open.
Planned for M3b (moved from M3a on 2026-12-08, ADR 0012; required for v0.1):
- Collect each process's start time (`/proc/<pid>/stat`, field `starttime`) and the upgrade
  history from `/var/log/dpkg.log` (read-only; "upgrade <package> <old> <new>" lines with their
  time).
- A process that started before the upgrade that replaced its files runs the previous version:
  the advisories whose fixed version lies above the previous and at or below the current version
  open with "restart needed".
- Without a log entry for the upgrade (rotated log, no log): `service-restart` with the reason
  "restart needed, security relevance unknown", not downgraded to P3.

*Closed 2026-12-20 (M3b PR 6), as planned, with these details:*
- *`procmaps` records each process's start time by the host's clock (`starttime` of
  `/proc/<pid>/stat` plus `btime` of `/proc/stat`); a new collector `dpkglog` reads
  `/var/log/dpkg.log` and its rotated copies (`dpkg.log.1`, `dpkg.log.N.gz`, newest first, up to
  the first missing or unreadable one), converts the local times with the root's
  `/etc/localtime` (UTC without it), and reports the upgrades of only those packages whose
  replaced files a running host process maps, with `since`, the oldest entry read.*
- *An upgrade's time is that of its `status unpacked <package> <new version>` entry: files are
  replaced between it and the `upgrade` entry (seen in a real log: `tzdata` 5 s apart). The first
  upgrade unpacked at or after the second the process started replaced what it loaded; the same
  second counts as after (rather too much than too little). Per package, the process that
  started first decides (the oldest version). It assumes a process loads a package's files at
  its start; one loaded later (`dlopen`) may run a newer version than the one reported.*
- *The version found starts the row kept for a restart (ADR 0013 amendment), on the first scan
  too. It counts only when the log covers the process's start (`since` at or before it);
  otherwise the row from an upgrade seen, or stored before, applies as it is. When both give a
  version and they differ, the older is kept: the process may have started before the version
  stored, and a log that says newer contradicts the upgrade seen (the maintainer's decision,
  2026-12-20). Its source version is the binary's without a binNMU suffix (`+b2`)
  when the installed binary's version is its source's or differs only by such a suffix;
  otherwise it is unknown.*
- *Unknown (no log, the log starts after the process, no upgrade logged since its start, a start
  time or the source version unknown, `dpkglog` not collected or failed) and no row kept: the
  pending restart names the package and why; `service-restart` is P2 with "restart needed,
  security relevance unknown: …; not lowered to P3", and the target says "(security relevance
  unknown)". A log entry that reinstalled the installed version is known: no advisory, P3.*
- *Not covered: a package removed and installed again after the process started (no `upgrade`
  entry: unknown), a log written in another time zone than `/etc/localtime` (a `TZ` set for
  apt), and the hour repeated when summer time ends (the earlier time is taken).*

The kernel's counterpart is the finding's `reboot` flag: the fixed kernel is installed, not
running ("… installed, not running: reboot needed"); it leads to `host-reboot`.

Tests in the matcher cover each case:
- an advisory that disappears closes the finding as `advisory_removed`, not `remediated`;
- a fixed version installed later still gives `remediated`;
- a rejected import closes nothing;
- a release that leaves the feed closes nothing by itself: its data is kept frozen, its hosts get the gap,
  and `os-migration` once its support has ended (`TestFrozenRelease`, `TestFrozenReleaseEnded`).
- a fixed library still loaded stays `fix_available` with "restart needed" until restarted;
  unknown restart state closes with the reason (`TestRestartNeeded`, `TestRestartUnknown`,
  `TestRestartOpensNothingNew`).

### Priority, and what it is based on

There is no NVD/CVSS feed in M3:
- **P0:** in CISA KEV, fix or not — **whatever its use** (changed 2026-12-07: procmaps sees only
  what runs at scan time; flaws in sudo, pkexec (PwnKit was in KEV), cron programs or setuid
  programs are exploited exactly when they are started). Debian urgency `unimportant` makes it P1
  (decided 2026-12-08, below).
- **P1:** EPSS ≥ 0.1, or Ubuntu priority `high`/`critical`, or Debian urgency `high`; or
  distribution support has ended (`os-migration`).
- **P2:** other fixable vulnerabilities; support ends within 90 days.
- **P3:** everything else.

Use (decided 2026-12-07):
- "Not in use" lowers only findings not in KEV, by one level (P1 → P2, P2 → P3; changed
  2026-12-08: not in use is not "not exploitable" — an attacker can start the program, a cron job
  can run it after the scan), and only when the scan shows both that no running process outside
  containers loads the source's packages (`procmaps`) and that they hold no privileged program
  (setuid, setgid or file capabilities, collector `privileged`). Unknown use (a collector failed
  or did not run) lowers nothing. The reason says it: "not in use by a running process
  (P1 → P2)", "privileged program /usr/bin/sudo (setuid, setgid or capabilities): not lowered",
  "use unknown (procmaps failed): not lowered".
- Within the same priority, use orders the actions: more targets using what an action fixes
  come first.
- An action has the highest priority of the findings it resolves. One `package-upgrade` per
  ecosystem and source package; when the candidate does not close every open advisory of the
  source on its targets, it shows "closes 2 of 3 CVEs" and why each other one stays open.
- `service-restart` and `host-reboot` take the priority of the findings that wait for them (a
  KEV fix not restarted is P0). A restart or reboot no finding waits for (replaced files of a
  package without an open finding, a newer kernel installed, `/run/reboot-required`) is P3.
- When KEV or EPSS data is missing or stale, every vulnerability action says so in its reasons
  ("no CISA KEV data yet: priority without it").

`apt-sources` (decided 2026-12-08). A `fix_published` finding has no `package-upgrade`: apt cannot
install the fix. When the cause lies in the host's package sources, the host gets an `apt-sources`
action, one per host and cause (the variant), so the gap shows in the action queue:
- `refresh`: the apt lists are older than `apt_lists_max_age`, the host has no lists of its
  release at all, or the security suite is configured but has no list — "Refresh the package
  lists (apt update)";
- `add-security`: the security suite is not configured (or, with the sources unknown, has no
  list) — "Add the security repository";
- `enable-esm`: the fix exists only via Ubuntu Pro — with Ubuntu (M3b).

Its priority is the highest of the host's open `fix_published` findings (KEV: P0); without such a
finding a cause makes no action, since nothing is missing. The matcher cannot tell which cause
blocks which fix, so each finding counts for every cause of its host.

Corrected 2026-12-08, after a run against live data: a missing list is not a missing repository.
The first version said "security repository not configured" whenever apt had no list for the
security suite; the demo containers have it configured, but their images remove all lists. The
collector now reports the configured sources (suites only, never URIs), and the matcher decides
between `refresh` and `add-security` from them; without them the reason names both possibilities.
The same run showed that a list the collector cannot read (lz4) was treated as missing; it now
counts as present, and the candidate as unknown; the collector has since learnt to read lz4
(its own decoder, standard library only), so this remains for zstd, xz and damaged lists. A `fix_published` finding
without a host-wide cause (aptsources failed, a pin, a mirror that lags behind) makes no action;
its reason stays on the finding and in the `package-upgrade` of its source ("not closed: …").

Summary (decided 2026-12-08): such findings are counted on the summary by cause ("2 published
fixes on 1 host: package lists unknown (aptsources failed) (2)"); the causes are the matcher's own
(`match.FixCause`): package lists unknown, lists not readable, not in the configured sources, only
an older version in the sources, version not comparable. Provenum does not evaluate apt pinning,
so "a pin" above shows as the version the lists offer, not as a cause of its own. "aptsources
failed" and lists that cannot be read are also coverage gaps of the host. A finding in CISA KEV
that no action fixes (no fix in the distribution, or a published fix no `apt-sources` action
covers) is listed on the summary with CISA's `requiredAction` and `notes`, which the KEV import
keeps since then (migration 0019 makes the next sync import the catalog again).

Debian urgency `unimportant` and Ubuntu priority `negligible` cap a finding at P3. Debian usually
assigns `unimportant` when the vulnerable code is not shipped or not reachable in the package.
Rules (confirmed 2026-12-06):
- Such a finding without an available fix goes to the watchlist only and creates no action, and
  EPSS does not lift it.
- With an available fix it may still be part of a P3 `package-upgrade`.
- `reasons[]` names the classification, for example "Debian urgency: unimportant (capped at P3)".

KEV and `unimportant` (decided 2026-12-08; the first version said "KEV still lifts it to P0").
Found against live data: CVE-2026-123158 in OpenSSH is in CISA KEV since 2026-11-09, and the
Debian Security Tracker has it open in bookworm and trixie with urgency `unimportant`, without a
fix. This is not a contradiction: the vulnerability concerns only builds with musl and without PAM
(Alpine and the like), which Debian's package is not. KEV says a vulnerability is exploited
somewhere; Debian's urgency says whether its package is the affected configuration. Rules:
- In KEV, `unimportant`, no fix in Debian (`affected`): not listed as a known exploited
  vulnerability without a fix, nor on the watchlist, but `unconfirmed` with the reason "KEV
  listed, Debian rates unimportant (likely not the affected configuration)" and the tracker link;
  it shows in `provenum actions --unconfirmed`, not as an alarm.
- In KEV, `unimportant`, fix available: the `package-upgrade` stays, at **P1** instead of P0, and
  `reasons[]` names both assessments: "in CISA KEV since …" and "Debian urgency: unimportant,
  likely not the affected configuration (KEV: P1 instead of P0)". Restarts, reboots and
  `apt-sources` take that priority as usual.
- In KEV, `unimportant`, fix published but not installable: likewise **P1**, not on the summary's
  KEV list — Debian's assessment does not depend on whether the fix is installable. With a
  host-wide cause it is part of that host's `apt-sources` action (P1, `reasons[]` naming both
  assessments); without one it is counted under "not installable" like any other finding.
- Unchanged: use never lowers a KEV finding (decided 2026-12-07). That rule concerns the use on the
  host, not the distribution's assessment; a KEV finding Debian rates `unimportant` stays P1 when
  not in use ("not in use by a running process (KEV: stays P1)").
- Ubuntu's `negligible` follows the same rules with M3b.

`reasons[]` always shows what the priority is based on, also when data is missing. Examples:
- "in CISA KEV since 2026-03-01"
- "EPSS 0.42 (2026-12-05)"
- "Debian urgency: high"
- "Debian urgency: unimportant (capped at P3)"
- "no severity from Debian (urgency not yet assigned); priority from EPSS 0.02"
- "used by nginx.service, other processes"
- "not in use by a running process (P1 → P2)"
- "in CISA KEV since 2022-06-27" with "privileged program /usr/bin/pkexec (setuid, setgid or
  capabilities), not running (KEV: stays P0)", or "not in use by a running process (KEV: stays P0)"
- "in CISA KEV since 2026-11-09" with "Debian urgency: unimportant, likely not the affected
  configuration (KEV: P1 instead of P0)"

### Security support ended or limited (debian-security-support, decided 2026-12-09)

Debian's Security Team lists source packages whose security support ends before the release's or
is limited ([feeds.md](../feeds.md#debian-security-support)). The matcher records, per host, the
installed source packages the list names, by the host's Debian major version (`VERSION_ID`):

- **Ended** (the date is today or earlier, or not stated): a section of its own on the summary
  (package, hosts, date, Debian's reason, the open advisories there), and the reason "Debian
  security support for X ended on DATE: no further security fixes" on each finding's evidence.
  Its advisories without a fix leave the watchlist: no fix will come, so waiting for one is not
  the next step. A KEV advisory among them stays on the KEV list, with "no fix in Debian: its
  security support for X ended" as the reason. Published fixes still lead to actions as usual.
- **Ending** (a date in the future): a line on the summary when it is within 90 days, as for an OS
  release; otherwise level 3 only.
- **Limited**: level 3 only (the host's detail and the finding's evidence), no summary line.
- No action kind of its own in M3a: removing or replacing the package is the operator's decision,
  and the summary section names it. Whether a `package-replace` or similar kind follows is open.

The list changes no finding's state: the findings stay open with their tracker status. A new
list rematches every host, like the tracker and endoflife.date.

### Kernel

- **Source package.** Kernel binary packages are mapped to the source package the advisories
  name, with their own table-driven tests.
  - Debian: `linux-image-*` (also from `linux-signed-<arch>`) map to `linux`. The binary version
    is the `linux` version (to be confirmed against fixtures).
  - Ubuntu: its variants are separate source packages in Ubuntu's data, such as `linux-hwe-6.8`,
    `linux-aws` and `linux-azure`. `linux-signed-*`, `linux-image-*` and `linux-modules-*` map to
    the variant they were built from.
- **Version compared.** For findings on the kernel, the **running** kernel's package version is
  compared, not the newest installed one:
  - Running version is below the fix, and an installed image is at or above it: `host-reboot`,
    with the reason "fixed kernel installed, not running".
  - No installed image is at or above the fix: `package-upgrade` of the kernel, with "reboot
    needed" shown as its impact.
  - The running kernel is not from a package (WSL, custom build): the finding is unconfirmed, and
    coverage shows the gap.
- **Debian, as implemented (2026-12-07).** Verified against the bookworm-security Packages and
  Sources indices and Debian's kernel packaging:
  - `linux-signed-<arch>` maps to `linux`, `linux-signed-<series>-<arch>` to `linux-<series>`
    (bookworm also has `linux-6.12`). Image and meta packages (`linux-image-amd64`) carry the
    `linux` version as their binary version.
  - The running version is the **build** of the running kernel: Debian kernels end `uname -v`
    with "Debian <linux version> (<date>)". The image package version is not enough, because
    image names do not change with every upload (`linux-6.12` 6.12.115-1~deb12u1 and -2~deb12u1
    both install `6.12.115+deb12-amd64`), so an upgrade can replace the running release's image
    in place. Without the build (older collector, unparsable `uname -v`), the running image's
    package version is compared: below the fix is certain, at or above is not, so no kernel
    finding closes and the host shows the gap.
  - A fixed image installed but not running: `fix_available` with the reason "fixed kernel …
    installed, not running: reboot needed" (later `host-reboot`). apt offers the fix through an
    image or meta package: `fix_available` with "…; reboot needed after the upgrade" (later
    `package-upgrade`); the finding then also names that package with its candidate, which is what
    the `package-upgrade` installs (2026-12-08), not the running image. Otherwise `fix_published`. Closed as `remediated` with "fixed version …
    or newer running".
  - The actions follow from the reason: "installed, not running" leads to `host-reboot`, never to
    `package-upgrade` (confirmed 2026-12-07).
  - Only the running kernel's source is matched; another installed kernel series is a gap. When a
    successful scan proves by the build that another series runs (linux → linux-6.12), the old
    series' open findings close as `package_removed` with "running kernel moved to linux-6.12",
    not as `remediated` (decided 2026-12-07). A build whose series differs from the running image
    package's is not trusted. A
    running kernel that is not from a package: with no Debian image installed (WSL, containers)
    the kernel is not matched (gap); with images installed, the newest stands in and the findings
    are `unconfirmed`. Kernel unknown (collector failed or not run): not matched, findings stay.
- **Unfixed kernel CVEs** (hundreds per release) appear on the watchlist as one counted line per
  host and kernel ("linux: 312 open CVEs without a fix"), not one line each. KEV entries among them
  are still shown on the summary.
- **Livepatch** (replaced on 2026-12-19, amendment below). ~~A collector reports the enabled live
  patches (`/sys/kernel/livepatch`, read-only). While a livepatch is active, kernel findings that
  would lead to `host-reboot` are `unconfirmed`, with the reason "Livepatch active: may already
  cover this CVE", and no `host-reboot` is created.~~ Matching Canonical's LSN data can confirm
  them later. Debian rarely uses livepatching, so this lands with Ubuntu.

## Consequences

- An operator never gets a "fix available" that `apt upgrade` would not install.
- Debian findings without KEV or EPSS data are mostly P2. `reasons[]` says so instead of
  suggesting a severity Provenum does not have.
- ~~A host with Livepatch never gets a reboot action Provenum cannot justify.~~ Since 2026-12-19:
  a host with Livepatch never loses a reboot action Provenum cannot show to be unnecessary.
- "Fixed" counts only what a host verifiably installed. A renamed or withdrawn advisory never
  looks like progress.

## Amendment (2026-12-19): Livepatch makes no finding go away

Context: the rule above made kernel findings `unconfirmed` and dropped `host-reboot` whenever any
livepatch was active. An active livepatch says nothing about which CVEs it covers: Canonical's
Livepatch fixes a selection of high and critical kernel CVEs, and a host can run a livepatch that
predates a new kernel CVE. The old rule would hide a kernel KEV entry behind any livepatch, a false
all-clear (principle 2: a false all-clear costs more trust than a missing feature).

Decision (maintainer, 2026-12-19; built with M3b PR 3):

- The collector still reports the enabled live patches (`/sys/kernel/livepatch`, read-only).
- A kernel finding keeps its state while a livepatch is active. It gets the note "Livepatch
  active, coverage not checked".
- A kernel KEV entry stays an alert with its priority.
- `host-reboot` is never left out because of a livepatch, unless it is shown that the active
  livepatch covers exactly this CVE (Canonical's LSN data, later). Until then the reboot stays,
  with the same note.

Consequences: no finding, alert or reboot disappears because of a livepatch; hosts with Livepatch
may show reboots they do not strictly need until LSN matching lands. That is the accepted cost.

## Amendment (2026-12-19): Ubuntu's data in the same states and priority

Context: M3b PR 2 matches Ubuntu hosts against Canonical's OSV data (ADR 0009 amendment). That
data has no status besides fixed or not, a priority instead of an urgency, a second archive
(Ubuntu Pro's ESM) and no record for what is not affected or not checked.

Decision (built with M3b PR 2):

- Per source package and CVE, the standard archive's fix counts; without one, Ubuntu Pro's. The
  states are those above: Ubuntu has no `undetermined` and no "never affected".
- A fix only Ubuntu Pro has that apt does not offer is `fix_published` with the reason "fix only
  via Ubuntu Pro (ESM)" first. On a host without ESM lists or suites, the `apt-sources` variant
  `enable-esm` counts exactly those findings; the other variants do not count them, since
  refreshing the lists cannot bring a fix from an archive the host does not have. A host with
  esm-infra or esm-apps never gets `enable-esm` (maintainer, 2026-12-19), and a host whose fixes
  are all in the standard archive is not told to enable Ubuntu Pro.
- Ubuntu's priority stands where Debian's urgency does. `negligible` is treated as `unimportant`:
  P3 without KEV, P1 instead of P0 with KEV, never a known exploited vulnerability without a fix
  (`KEVNegligible`). The other priorities are reasons only, as Debian's urgencies are.
- A CVE without a record for the host's release is unknown in `provenum where`, never "not
  affected": Canonical's data leaves out both.
- Ubuntu's kernel is not matched until M3b PR 3: a gap, never "up to date"; FIPS, Realtime and
  BlueField kernels are "no advisory data".

Consequences: Ubuntu findings, actions and alerts follow the Debian rules without new states.
"Not affected" for Ubuntu needs another source than OSV (ROADMAP M3b, open question).

## Amendment (2026-12-20): Ubuntu's kernel by variant

Context: M3b PR 3 matches Ubuntu's kernel. Canonical's data names the kernel by variant (the
source that builds the modules and the unsigned image: `linux`, `linux-hwe-6.17`, `linux-aws`),
the signed image the host runs comes from another source (`linux-signed[-<variant>]`), and
Ubuntu's meta packages move on to newer series (`linux-image-generic-hwe-24.04` to
`linux-hwe-7.0`). Verified against the noble-updates and jammy-updates indices, the `linux`
source package and Canonical's data on 2026-12-20 ([findings.md](../findings.md#ubuntu-hosts)).

Decision (built with M3b PR 3):

- The running kernel's variant is the source of its image package, `linux-signed[-<variant>]`
  counted as `linux[-<variant>]`; its build is `<ABI from uname -r>.<upload from uname -v>`.
- A CVE that does not list the host's variant in the release has no data for it: no finding, and
  an open finding stays while the CVE lists other variants there (maintainer, 2026-12-19). A CVE
  gone from the release's kernel rows closes it as `advisory_removed`, as for any source. One
  that would be an alert (CISA KEV, watchlist, EPSS at or above the threshold; maintainer,
  2026-12-20) is to check: an `unconfirmed` finding, no action, a known exploited one shown among
  the known exploited vulnerabilities without a fix ("to check: no data for kernel variant …"),
  as Debian's KEV entries without a fix are, and a host gap; it closes as `advisory_removed` when
  it would no longer be an alert. The matcher therefore takes the alert criteria from the
  actions (`match.Options.Alerts`) and recomputes after a KEV or EPSS import and a watchlist
  change. The others count only in a quiet note on the host (`Gap.Note`), which does not make the
  host's state unknown and is not among the summary's coverage gaps.
- The next kernel is the meta package's candidate; when it is of a newer series, that variant's
  own row decides whether the upgrade brings the fix, and a variant the CVE does not list leaves
  it `fix_published` with "whether it has the fix is unknown".
- FIPS, Realtime and BlueField kernels stay "no advisory data" (decided 2026-12-19), although the
  standard 24.04 ecosystem lists `linux-realtime` too: their fixes come through ecosystems the
  feed does not import, so matching the standard rows alone could miss the fix.

Consequences: an Ubuntu kernel is either matched by its own variant or a named gap; neither a
missing variant nor a moved meta package reads as fixed.
