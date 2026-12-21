# Findings

Provenum matches each host's installed packages against advisory data and keeps the result as
**findings**: one per host, source package and advisory. Findings are evidence underneath actions;
the actions ([actions.md](actions.md)) are what you work from.

Debian hosts are matched against the [Debian Security Tracker](feeds.md) and Ubuntu hosts against
[Canonical's OSV data](feeds.md#ubuntu-osv), kernel included ([Ubuntu hosts](#ubuntu-hosts)). Containers of Debian- and Ubuntu-based images are matched too ([where.md](where.md#containers)).

## How a host is matched

- The installed **source** version of each package is compared with the fixed version the tracker
  names for the host's release (Debian version rules, backports included). It is used exactly as
  dpkg records it in the `Source:` field; when that field names no version, the source version is
  the binary version, epoch included. An epoch that only the binary package carries (`bsdutils
  1:2.38.1-…` of source `util-linux 2.38.1-…`) is not added to the source version.
- Packages whose files are not on disk (`config-files`) are not matched.
- The kernel is compared by the **running** kernel, not by the newest installed one: its build
  version from `uname -v` (Debian kernels end it with "Debian 6.1.192-3 (…)"). Signed images
  (`linux-signed-amd64`) count as source `linux`, `linux-signed-6.12-amd64` as `linux-6.12`.
  - A fixed kernel that is installed but not running: `fix_available`, "reboot needed".
  - The build is unknown (an older `provenum-collect`): compared by the running image's package
    version, and no kernel finding closes.
  - A kernel not from a Debian package: on WSL and in containers the kernel is not matched; with
    Debian images installed, the newest stands in and the findings are unconfirmed.
  - Another installed kernel series than the running one is not matched. When a scan proves that
    another series runs, the old series' findings close as `package_removed` ("running kernel
    moved to linux-6.12").
  - **Live patches** (`/sys/kernel/livepatch`, Canonical Livepatch or kpatch) change nothing:
    which CVEs a live patch covers is not checked, so a kernel finding stays as it is, with the
    note "Livepatch active, coverage not checked (<patch>)", a kernel CVE in KEV stays an alert,
    and `host-reboot` stays ([ADR 0010](adr/0010-finding-states-priority-kernel.md)). The host has
    the gap "Livepatch active, coverage not checked".
  Each of these shows as a gap of the host.

## Ubuntu hosts

Ubuntu hosts take the same path, with Canonical's data for the host's release (`VERSION_ID`,
24.04) and the ecosystem `Ubuntu:24.04` ([ADR 0012](adr/0012-web-ui-before-ubuntu.md)):

- Per source package and CVE, the standard archive's fix counts if it has one; otherwise Ubuntu
  Pro's (ESM). A source or CVE the data does not list has no finding: Canonical's data leaves out
  what is not affected, and what it has not checked.
- **A fix only Ubuntu Pro has** that apt does not offer is `fix_published` with the reason "fix
  only via Ubuntu Pro (ESM)". On a host without Ubuntu Pro (neither ESM lists nor ESM suites in
  the configured sources, `<codename>-infra-security`, `<codename>-apps-security`) it says "Ubuntu
  Pro is not enabled on this host", and the host gets the `apt-sources` action `enable-esm`
  ([actions.md](actions.md#package-sources-apt-sources)). A host with esm-infra or esm-apps is never told to enable
  it: its reason names the archives enabled.
- Ubuntu's priority (`critical` to `negligible`) stands where Debian's urgency does; `negligible`
  counts as Debian's `unimportant` ([actions.md](actions.md#priority)). Canonical's data has no status of its own
  besides fixed or not.
- Packages from other repositories follow the rules of [Packages not from Debian](where.md#packages-not-from-debian),
  "not from Ubuntu": the version markers (`~noble`, `~ubuntu.24.04~noble`, `pgdg24.04`,
  `+deb.sury.org`, `~ppa1`) and the lists (Origin `Ubuntu`, `UbuntuESM` and `UbuntuESMApps` are
  Ubuntu's own; a FIPS or PPA list is not). Ubuntu's data names no repository versions, so "newer
  than Ubuntu's" cannot be told. Ubuntu's backports (`~bpo24.04.1`) are "Ubuntu backports (no
  security support)", not assessed.
- **The kernel** is compared by the running kernel, as on Debian, with its **variant**: Canonical
  names the kernel by the source package that builds the modules and the unsigned image (`linux`,
  `linux-hwe-6.17`, `linux-aws`, `linux-aws-7.0`; 54 variants for 24.04). The signed image
  `linux-image-6.8.0-90-generic` comes from `linux-signed`, which counts as `linux`;
  `linux-signed-hwe-6.17` as `linux-hwe-6.17`, `linux-signed-aws` as `linux-aws`. The running
  build is the image's ABI from `uname -r` and the upload from `uname -v` (`#91-Ubuntu …` →
  `6.8.0-90.91`, `#40~24.04.1-Ubuntu …` → `6.17.0-40.40~24.04.1`); a signed image's own `+1`
  does not count.
  - **A CVE that does not list the host's variant has no data for it**: no finding, never "not
    affected"; an open finding stays as it is while the CVE lists other variants in the release.
    **One that would be an alert** (in CISA KEV, on the watchlist, or with an EPSS score at or
    above the alert threshold, unless the EPSS data is stale; ADR 0015) is to check: an
    `unconfirmed` finding ("no data for kernel variant linux-gke in 24.04: Canonical lists this
    CVE for other kernel variants only"), which makes no action and never closes as fixed. The
    summary counts it among the unconfirmed findings; a known exploited one is also shown among
    the known exploited vulnerabilities without a fix to install ("to check: …"), a watched one on
    the watchlist. The host has the gap "Kernel vulnerabilities to check". It closes as
    `advisory_removed` when it would no longer be an alert, so the matcher recomputes after a KEV
    or EPSS import and a watchlist change. **The others**, which would never be an alert, count
    only in the quiet note "Kernel variant not in Canonical's data for some CVEs" on the host
    (their number in its detail): a note does not make the host's state unknown and is not among
    the summary's coverage gaps (requested 2026-12-20). A variant Canonical lists nothing for in
    the release has the gap "No vulnerability data for kernel <variant>".
  - The next kernel comes through the meta package (`linux-image-generic`,
    `linux-image-generic-hwe-24.04`, `linux-image-aws`), whose candidate may be of a newer
    series, so of another variant: on 24.04 `linux-image-generic-hwe-24.04` now brings
    `linux-hwe-7.0`, `linux-image-aws` `linux-aws-7.0`. That variant's row decides: fixed at or
    below the candidate is `fix_available`; unfixed, or not listed for the CVE ("whether it has
    the fix is unknown"), `fix_published`.
  - An installed image of another variant that is not running is not matched (gap). When a scan
    proves that another variant runs, the old variant's findings close as `package_removed`
    ("running kernel moved to linux-hwe-7.0").
  - A host running a FIPS, Realtime or NVIDIA BlueField kernel (`uname -r` ends with `-fips`,
    `-realtime` or `-bluefield`) has the gap "No vulnerability data for the FIPS kernel", never
    "up to date": Provenum does not import those ecosystems.
- A release that is not imported (`feeds.sources.ubuntu-osv.releases`) has the gap "no advisory
  data", as on Debian.
- **Ubuntu containers** are matched with Canonical's data for the container's own release, as
  Debian containers are with Debian's ([where.md](where.md#containers)): a fix is "fixed in
  Ubuntu: pull or rebuild the image". A fix only Ubuntu Pro has is in no public image, so the
  finding is `affected` (no fix for the container) with the reason "fix only via Ubuntu Pro
  (ESM): not in the public images; only an image built with Ubuntu Pro attached has it" and Ubuntu
  Pro's fixed version. Kernel packages in a container are not matched: the kernel is the host's.

## States

| State | Meaning |
|---|---|
| `affected` | Vulnerable; Debian has no fix (yet) |
| `fix_published` | Debian has a fix, but the host's apt cannot install it yet. The finding says why |
| `fix_available` | Every affected package has the fixed version (or newer) as its apt candidate; or the fix is installed, but still needs a restart (`restart needed: …`) or a reboot (the kernel) |
| `remediated` | A successful scan shows the fixed version or newer installed (the kernel: running), and no running process still uses the old files |
| `advisory_removed` | Closed: the tracker no longer lists the advisory for this package and release (reason `advisory … no longer listed …`), or now lists the release as not affected (reason `tracker: release not affected`). **Not a fix** |
| `package_removed` | Closed: a successful scan shows no package of the source installed any more, or the host was upgraded to another release (reason e.g. `host upgraded bookworm → trixie`). **Not a fix** |

Reasons for `fix_published`:
- `package lists unknown (aptsources failed)`
- `apt candidate unknown: N package lists could not be read (unsupported compression zst)` (a list
  apt uses exists but could not be read: a compression the collector does not support, or a
  damaged file; also a coverage gap)
- `security repository not configured (no source for bookworm-security)`
- `bookworm-security is configured, but apt has no package list for it (apt update has not run since it was added)`
- `no package lists for bookworm (apt update has not run, or the lists were removed)`
- `no package list for bookworm-security (the security repository is not configured, or apt update has not run since it was added)` (the configured sources are unknown)
- `apt lists N days old` (older than `apt_lists_max_age`, default 48 hours, at collection time)
- `bookworm-security lists N days old` (the newest list of the security suite is older than 7 days, or than
  `apt_lists_max_age` if that is longer, while lists of other suites are newer: a security mirror that
  stands still; measured by the list file's mtime, which apt sets to the server's `Last-Modified`)
- `not in the configured package sources: …`
- `the configured package sources offer … at most (…), older than the fix`
- `candidate version not comparable: …`

A missing security repository and stale apt lists also make an `apt-sources` action for the host
([actions.md](actions.md#package-sources-apt-sources)).

The apt candidate is the highest version in a list apt upgrades to by default, as apt chooses it
without preferences: lists marked `NotAutomatic` count only with `ButAutomaticUpgrades`, and such a
list (backports, priority 100) upgrades only a package installed from there, never one whose
installed version the release's lists (priority 500) offer. A fix that only such a list has is named
in the reasons. Pins are not evaluated.

## Restart needed

Upgrading a package replaces its files on disk, but a running process keeps the old ones loaded
until it restarts. A finding is therefore `remediated` only when the fix is installed and no running
process still maps deleted files of the source's packages (from `procmaps`, which needs root):
- Until then it stays `fix_available` with "fixed version … or newer installed; restart needed:
  cron.service, bash (pid 900)": systemd units, or the process name and PID outside a unit.
- When Provenum cannot tell (procmaps failed or was not collected, or host processes could not be
  mapped to packages), the finding closes as `remediated` with the second reason "restart state
  unknown (procmaps failed)".
- After an upgrade Provenum has seen, it keeps the **oldest version still loaded** per package
  until the processes restart: with 3.0.21 → 3.0.22 → 3.0.23 and a service running since 3.0.21,
  that is 3.0.21, even with a scan of 3.0.22 in between. Every advisory open at that version and
  fixed by the installed one is `fix_available` with "restart needed", also one published after
  the upgrade, and one closed while procmaps could not tell (it reopens). While procmaps cannot
  tell, the kept version stays; it goes when no host process maps the replaced files any more,
  the package is removed, or the kept version is installed again. Which old version a process
  loaded is not known: with one process since 3.0.21 and another since 3.0.22, 3.0.21 stays kept
  while either still runs (rather too much than too little).
- A fix that was already installed when Provenum first saw the host: the process start times
  and `/var/log/dpkg.log` tell which version a process that started before the upgrade still
  runs (collector `dpkglog`). That version is kept as above, also on the first scan, so its
  advisories that the installed version fixes open with "restart needed". It counts only when the
  log reaches back to the process's start; when it and a version kept after an upgrade seen
  differ, the older is kept. The process that
  started first decides; an upgrade counts from when its files were unpacked, and within the same
  second as the start it counts as after. A library loaded later than its process started
  (`dlopen`) may run a newer version than the one reported.
- When that cannot be told either (no log, rotated past the process's start, no upgrade logged
  since it started, a binary versioned apart from its source, an older collector), nothing opens,
  and the restart's security relevance is unknown: `service-restart` is P2 with "restart needed,
  security relevance unknown: version loaded not known for libssl3:amd64 (no /var/log/dpkg.log);
  not lowered to P3", not P3. Processes in containers do not count for host findings.

A finding is **unconfirmed** when Provenum cannot decide reliably, for example when Debian has not
determined yet whether the release is affected. Unconfirmed findings will create no actions.

## When findings change

Findings are recomputed after every scan or upload of a host, after an archived host is restored,
after every accepted import of the tracker or of endoflife.date, once a day after midnight UTC
(support states depend on the date), and once when the server starts. Archived hosts keep
their findings as they were.

Unknown is not absent:
- A failed or rejected feed import changes nothing.
- While the dpkg collector fails, no finding closes because of the host.
- A package inventory is used only for the release it was taken on: after an in-place upgrade
  with dpkg failing since, the host is not matched until dpkg succeeds again.
- When the tracker no longer has the host's release, its last good data is kept, frozen
  ([feeds.md](feeds.md#releases-missing-from-the-tracker)). The host is still matched against it and
  new findings open. An advisory missing from the frozen data closes nothing; the known fix
  installed still closes a finding as `remediated`, and a removed package as `package_removed`. The
  host shows the gap "advisory data for bookworm is out of date: release missing from the Debian
  Security Tracker since …".
- When the host's release was never in the tracker data, or is no longer configured, its findings
  stay open and the host shows the gap "no advisory data for Debian …".

Every state change is recorded with its time and reason.

## Support of the OS release

Each host also gets the support status of its OS release, from endoflife.date
([feeds.md](feeds.md#endoflifedate)). Only the release counts: software that the distribution
packages (nginx from Debian 12) is supported as long as the release is, even when its upstream
version is end of life. Upstream end of life applies only to software installed from upstream,
such as container images (later, see `ROADMAP.md`).

| Status | When | Leads to |
|---|---|---|
| `supported` | The support end (Debian: end of LTS) is more than 90 days away, or none is announced | — |
| `ending` | The support end is within 90 days | `os-migration`, P2 |
| `ended` | The support end is today or earlier, and no extended support applies | `os-migration`, P1 |
| `extended` | Debian: LTS ended, Freexian's ELTS sources are configured and ELTS still runs | gap "ELTS active, no advisory data", no `os-migration` |
| `unknown` | Provenum cannot tell; the reason says why | a gap, no `os-migration` |

`unknown` reasons:
- no endoflife.date data yet, or the data is stale (no successful check within 72 hours);
- the release is not in the endoflife.date data, or the host has no `VERSION_ID` (testing, sid);
- LTS ended and ELTS still runs, but the host's package lists are unknown (aptsources failed);
- Ubuntu: standard security maintenance ended and ESM still runs; whether ESM counts is decided
  with Ubuntu support.

ELTS is recognised from the host's apt lists: a list whose `Release` file has `Origin: Freexian`,
`Label: Freexian-Extended-LTS` and the host's codename (checked against Freexian's archive on
2026-12-07). The reason names the source, for example "Debian GNU/Linux 11 (bullseye): LTS ended
on 2026-08-31 per endoflife.date".

The status is kept with each host's match; the actions ([actions.md](actions.md)) turn
`ended` (P1) and `ending` (P2) into an `os-migration` action.

## Security support of single packages

Within a supported release, Debian ends or limits the security support of some source packages
early, listed in `debian-security-support` ([feeds.md](feeds.md#debian-security-support)). Each
match records the host's installed source packages that the list of its Debian major version names
(`provenum hosts show NAME`, `security_support`):

| Status | When | Shown |
|---|---|---|
| `ended` | `non-supported`, the date today or earlier, or no date stated | summary section, reason on the evidence, off "No fix yet" |
| `ending` | `non-supported` with a date in the future | a summary line within 90 days; host detail |
| `limited` | `limited` (for example only for trusted content) | host detail and evidence only |

The list changes no finding's state ([ADR 0010](adr/0010-finding-states-priority-kernel.md)). A
host matched before the list was first imported shows no limits; the feed's state on the summary
says whether it has been imported.
