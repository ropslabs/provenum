# ADR 0010: Finding states, unconfirmed findings, priority basis and the kernel

- Status: accepted (refines `docs/ARCHITECTURE.md` §3, §5.3 and §5.4)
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

Otherwise the finding is `fix_published`, with one or more reasons:
- "fix only via Ubuntu Pro": the fix exists only in a `Ubuntu:Pro:*` ecosystem.
- "security repository not configured": no list of the release's security suite.
- "apt lists N days old": the newest list of the release is older than the configured limit,
  2 days by default.
- "package lists unknown (aptsources failed)": unknown is not absent (principle 8).
- "candidate version not comparable": the binary package's version scheme does not match its
  source's, and the source version cannot be derived.

### `unconfirmed`

`unconfirmed` is a flag next to the state, with a reason; it is not a state of its own. Unconfirmed
findings:
- create no actions;
- are counted on the summary ("N findings unconfirmed — review");
- show their reason at level 3.

Cases:
- The source version has no epoch and the epoch cannot be reconstructed (the libbpf case).
- The tracker status is `undetermined`.
- The source package of a binary package cannot be determined.
- A kernel finding on a host with an active livepatch (see below).

### An advisory that leaves the feed closes a finding as `advisory_removed`, never `remediated`

Decided 2026-12-06. Advisories disappear from feeds:
- Debian replaces a `TEMP-…` ID with the CVE ID once one is assigned;
- an advisory is withdrawn or renamed;
- a source package or release is dropped from an advisory.

Provenum imports `TEMP-…` IDs as advisory IDs of their own. Rules:
- **`remediated` has one cause only:** a fresh, successful scan shows the fixed version (or
  newer) installed on the host (ARCHITECTURE §3).
- **Advisory removed:** when an accepted import no longer lists the advisory for the finding's
  source package and release, the finding is closed as `advisory_removed`. Its reason names
  what changed, for example "advisory TEMP-0000000-1A2B3C no longer in the Debian Security
  Tracker". It is never counted as fixed: not on the summary, not in the journal, not in any
  "fixed" count.
- **Only accepted imports close findings.** A failed, rejected or stale feed changes nothing
  (principle 8). An import that drops far more records than before, or a whole release, is
  rejected unless an admin forces it (ADR 0011).
- **A whole release leaves the feed** (as bullseye did): its findings are never closed as
  `advisory_removed`, also not after `--force`. They stay open, and the release's hosts get the
  coverage gap "no advisory data for Debian 11", or `os-migration` when its support has ended
  (ADR 0009). `advisory_removed` applies only while the release is still in the feed and only the
  advisory for this package is missing (decided 2026-12-06).
- **TEMP → CVE:** Provenum does not link the two IDs, because the tracker publishes no mapping.
  The CVE opens a new finding when the host is still affected, and the TEMP finding is closed as
  `advisory_removed`. A dismissal of the TEMP finding does not carry over.
- **Advisory back:** a closed `advisory_removed` finding reopens when the advisory returns for the
  same package and release.

Tests in the matcher cover each case:
- an advisory that disappears closes the finding as `advisory_removed`, not `remediated`;
- a fixed version installed later still gives `remediated`;
- a rejected import closes nothing;
- a release that leaves the feed, also by a forced import, closes nothing: its hosts get the
  coverage gap or `os-migration`.

### Priority, and what it is based on

There is no NVD/CVSS feed in M3:
- **P0:** in CISA KEV, on an in-use component, fix or not.
- **P1:** EPSS ≥ 0.1, or Ubuntu priority `high`/`critical`, or Debian urgency `high`, on an
  in-use component; or distribution support has ended (`os-migration`).
- **P2:** other fixable vulnerabilities; security-relevant restarts; support ends within 90 days.
- **P3:** everything else.

Debian urgency `unimportant` and Ubuntu priority `negligible` cap a finding at P3. KEV still
lifts it to P0. Debian usually assigns `unimportant` when the vulnerable code is not shipped or not
reachable in the package. Rules (confirmed 2026-12-06):
- Such a finding without an available fix goes to the watchlist only and creates no action, and
  EPSS does not lift it.
- With an available fix it may still be part of a P3 `package-upgrade`.
- `reasons[]` names the classification, for example "Debian urgency: unimportant (capped at P3)".

`reasons[]` always shows what the priority is based on, also when data is missing. Examples:
- "in CISA KEV since 2026-03-01"
- "EPSS 0.42 (2026-12-05)"
- "Debian urgency: high"
- "Debian urgency: unimportant (capped at P3)"
- "no severity from Debian (urgency not yet assigned); priority from EPSS 0.02"
- "used by running service nginx.service"
- "not in use by a running process"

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
- **Unfixed kernel CVEs** (hundreds per release) appear on the watchlist as one counted line per
  host and kernel ("linux: 312 open CVEs without a fix"), not one line each. KEV entries among them
  are still shown on the summary.
- **Livepatch.** A collector reports the enabled live patches (`/sys/kernel/livepatch`, read-only).
  While a livepatch is active, kernel findings that would lead to `host-reboot` are `unconfirmed`,
  with the reason "Livepatch active: may already cover this CVE", and no `host-reboot` is created.
  Matching Canonical's LSN data can confirm them later. Debian rarely uses livepatching, so this
  lands with Ubuntu.

## Consequences

- An operator never gets a "fix available" that `apt upgrade` would not install.
- Debian findings without KEV or EPSS data are mostly P2. `reasons[]` says so instead of
  suggesting a severity Provenum does not have.
- A host with Livepatch never gets a reboot action Provenum cannot justify.
- "Fixed" counts only what a host verifiably installed. A renamed or withdrawn advisory never
  looks like progress.
