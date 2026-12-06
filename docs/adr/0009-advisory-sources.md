# ADR 0009: Advisory sources: the Debian Security Tracker and Canonical's OSV data

- Status: accepted (changes `docs/ARCHITECTURE.md` §5.2, which named OSV.dev as the primary source
  for both distributions)
- Date: 2026-12-06

## Context

Provenum matches installed source packages against distribution advisories. The data must be
backport-aware, and it must say when a distribution has no fix and why (principle 2).

**Debian.** The Debian Security Tracker is where Debian records its security status. OSV.dev has
imported the tracker's data since 2024, next to its DSA/DLA records. OSV does not carry the
tracker's reasons for unfixed issues (`no-dsa`, `postponed`, `ignored`). Fetching both would give
two copies of the same facts, which can disagree while one of them lags behind.

The tracker's JSON export (`https://security-tracker.debian.org/tracker/data/json`) was checked on
2026-12-06:
- Size: 98 MB, 16 MB served gzip-compressed. Response headers: `Last-Modified`, `max-age=3600`.
- Structure:
  `{source: {CVE-id: {description, scope, debianbug, releases: {codename: {status,
  repositories: {suite: version}, fixed_version, urgency, nodsa, nodsa_reason,
  next_point_update}}}}}`.
- Content: 4,262 source packages and 86,755 CVE entries. Releases: bookworm, trixie, forky and sid.
  bullseye (Debian 11, LTS ended in August 2026) is no longer included.
- `status` is `resolved`, `open` or `undetermined`. A `fixed_version` of `"0"` means the release
  was never affected.
- `urgency` is `not yet assigned` in about 80 % of the release entries. Only 575 entries are
  `high`.
- `nodsa_reason` is `""` (no-dsa), `postponed` or `ignored`.

**Ubuntu.** Canonical publishes its own OSV records:
- `UBUNTU-CVE-*`, `USN-*` and `LSN-*`, at `security-metadata.canonical.com/osv` and in
  `github.com/canonical/ubuntu-security-notices`.
- Ecosystems such as `Ubuntu:24.04:LTS`, and `Ubuntu:Pro:20.04:LTS` for Pro.
- Ubuntu's priority in `severity` (`{"type": "Ubuntu", "score": "high"}`).

Canonical's OSV data shows every unfixed status (needed, deferred, ignored, needs-triage) in the
same way: affected, no `fixed` event.

## Decision

- **Debian: the Security Tracker JSON is the only advisory source.**
  - OSV.dev is not used for Debian.
  - The tracker's per-release status, fixed version, urgency and no-dsa reason are kept.
  - DSA/DLA numbers as evidence at level 3 come later (from the tracker's `data/DSA` and `data/DLA`
    lists).
- **Ubuntu: Canonical's OSV tarball**, fetched from Canonical, not the copy at osv.dev.
  - Ubuntu's priority is kept.
  - Needed, deferred and ignored cannot be told apart. This is accepted for now: unfixed findings
    go to the watchlist, not to the action queue.
- **Releases with advisory matching:**
  - Debian 12 and 13.
  - Ubuntu 22.04, 24.04 and 26.04.
  - Ubuntu 20.04 only through its Pro data.
  - Any other release (Debian 11, older or interim Ubuntu releases) gets no vulnerability matching.
    It gets a visible coverage gap ("no advisory data for Debian 11") and `os-migration` from the
    EOL data, never silence.
- **Order:** Debian first, completely (feed, matcher including the kernel, actions, CLI), checked
  against the snapshot host (ROADMAP M3). Ubuntu after that.

### Data licences and fixtures

Checked on 2026-12-06 against the publishers' own pages and repositories:

| Feed | Licence | Fixtures in `testdata/feeds/` |
|---|---|---|
| Debian Security Tracker | **None stated.** The tracker website, its JSON and the `security-tracker` repository on salsa carry no licence. Only the scripts have GPL headers. | Synthetic files in the exact format: real structure and field values, invented CVE IDs, no descriptions. No verbatim excerpts. |
| `debian-security-support` | GPL-2.0-only (`debian/copyright`, `Files: *`) | Synthetic, same reason; the format is a plain list |
| Canonical OSV (`ubuntu-security-notices`) | CC BY-SA 4.0 | Small real excerpts, with attribution and the licence noted next to them |
| CISA KEV | CC0 1.0 | Small real excerpt |
| FIRST EPSS | Free, no registration. "Attribution is requested when EPSS data is used in publications or products" (EPSS FAQ) | Small real excerpt. The UI and docs credit EPSS to FIRST |
| endoflife.date | MIT | Small real excerpt with the MIT notice |

Provenum servers download the feeds themselves and keep the data locally. The project does not
redistribute feed data. An offline bundle is exported by the operator from their own server.

A scheduled CI job runs every parser against the live feeds and stores nothing. This catches
format changes that synthetic fixtures cannot show.

## Consequences

- One source per distribution: there are no disagreements between two copies to resolve, and
  state and reason come from the same record.
- Debian findings rarely carry a severity. `urgency` is mostly unassigned, and there is no CVSS
  (ADR 0010). Their priority comes mainly from KEV and EPSS.
- When Debian's tracker licence is clarified, real excerpts can replace the synthetic ones.
