# ADR 0009: Advisory sources: the Debian Security Tracker and Canonical's OSV data

- Status: accepted (changes `docs/ARCHITECTURE.md` §5.2, which named OSV.dev as the primary source
  for both distributions); amended 2026-12-19 (Ubuntu import, below)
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
  - Debian 12 and 13: the Debian releases with security support. The tracker import keeps only
    these, and it takes them from the tracker's own data: a release whose rows name a
    `<codename>-security` suite (decided 2026-12-07). forky (testing) and sid are not imported.
    A new stable release or the end of a release's security support (including LTS, which uses
    the same suite) needs no code change. `feeds.sources.debian-tracker.releases` sets the list
    explicitly instead. A release that leaves the list unconfigured is a missing release: its last
    good data is kept, frozen, and its findings are not closed (ADR 0010, ADR 0011, changed
    2026-12-07; before, the import was rejected unless forced).
  - Ubuntu 22.04, 24.04 and 26.04.
  - Ubuntu 20.04 only through its Pro data.
  - Any other release (Debian 11, older or interim Ubuntu releases) gets no vulnerability matching,
    except against the frozen data of a release that left the tracker (ADR 0011). It gets a
    visible coverage gap ("no advisory data for Debian 11", or "advisory data … out of date"),
    never silence.
  - `os-migration` for such a release comes from the EOL data, but not for a Debian release that
    has Freexian's Extended LTS (ELTS) sources configured. Such a host still receives security
    updates, so it gets the coverage gap "ELTS active, no advisory data" and no `os-migration`
    (decided 2026-12-06). `os-migration` follows only when no ELTS source is configured, or when
    ELTS for that release has ended too. ELTS is recognised from the `aptsources` lists. Checked on
    2026-12-07 against Freexian's `Release` files of stretch, buster and bullseye
    (`deb.freexian.com/extended-lts/dists/<codename>/Release`): a list with `Origin: Freexian`,
    `Label: Freexian-Extended-LTS` and the host's codename. The end of ELTS is endoflife.date's
    `eoesFrom` for Debian.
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

Every feed is credited wherever its data is shown: `provenum feeds`, `docs/feeds.md` and the web
UI (decided 2026-12-06). This includes the Debian Security Tracker, as promised in the licence
inquiry.

**Debian tracker data until its licence is clarified** (decided 2026-12-06): each Provenum
installation downloads it itself, with Provenum's User-Agent (ADR 0011). The repository contains
only synthetic fixtures, and the offline bundle contains no tracker data (ADR 0011). The project
asks the Debian Security Team about excerpts as test data, passing the data on in an offline
bundle, and the licence or attribution that applies. Clarifying this is a v0.1 release item (section "v0.1 release", ADR 0012).

A scheduled CI job runs every parser against the live feeds and stores nothing. This catches
format changes that synthetic fixtures cannot show.

## Consequences

- One source per distribution: there are no disagreements between two copies to resolve, and
  state and reason come from the same record.
- Debian findings rarely carry a severity. `urgency` is mostly unassigned, and there is no CVSS
  (ADR 0010). Their priority comes mainly from KEV and EPSS.
- When Debian's tracker licence is clarified, real excerpts can replace the synthetic ones.

## Amendment (2026-12-19): the Ubuntu import as built (M3b PR 1)

Checked on 2026-12-18/19 against `osv-all.tar.xz` and Canonical's OSV documentation:

- **Size.** The tarball is 73 MB but holds **15.1 GB** of JSON: 72,092 `UBUNTU-CVE` records (14.5 GB;
  kernel CVEs up to 3.1 MB each, listing every binary package of every kernel variant), 9,275 USN
  and 58 LSN records. Only the `UBUNTU-CVE` records are read, streamed: nothing is unpacked to
  disk. Limits: 320 MiB download, 32 GiB decompressed, 16 MiB per record file (decided
  2026-12-19). xz is decompressed with `github.com/ulikunitz/xz` (pure Go, BSD-3-Clause, server
  only; the standard library has no xz).
- **Rows.** One row per source would give 2,842,123 rows for 20.04, 22.04, 24.04 and 26.04, 95 %
  of them kernel sources (each kernel CVE for each of up to 54 kernel variants per release).
  Stored like that (option A), an import took 7–8 minutes and the database 600 MB on the
  development machine. **Option B, decided 2026-12-19:** every source that is not a kernel keeps
  one row per release, source, CVE and archive (119,739 rows); the kernel gets one row per release,
  CVE and archive with every variant listed and its fixed version (88,902 rows). An import then
  takes about 2 minutes, the data about 100 MB per generation (docs/benchmarks.md). A source is a
  kernel when it builds a `linux-image-*` package: true for exactly the 139 kernel sources in the
  data of 2026-12-18, while the prefix `linux` would also take `linux-firmware`, `linuxptp`,
  `linux-entra-sso` and `linuxcnc`. **A host's kernel variant missing from a CVE's list is "no
  data" (unknown), never "not affected"** (decided 2026-12-19; tested with the kernel matching,
  M3b PR 3).
- **Ecosystems.** `Ubuntu:<release>:LTS` (standard archive) and `Ubuntu:Pro:<release>:LTS` (ESM),
  both kept per row (`pro`). 20.04 is matched with both: its standard archive still holds the
  fixes released before its standard maintenance ended. FIPS, Realtime and NVIDIA BlueField
  ecosystems are not imported (decided 2026-12-19); hosts running such kernels get a coverage gap
  (ROADMAP M3b). Interim releases are not imported, as decided above.
- **Releases.** The data still lists 14.04 to 18.04 and does not say which releases are supported,
  so the default list (20.04, 22.04, 24.04, 26.04) is in the code; a new LTS release needs a code
  change or `feeds.sources.ubuntu-osv.releases`. Release names are VERSION_IDs (`24.04`), which
  is also how hosts and endoflife.date name them.
- **Status.** As the documentation says: not-affected is absent, released has a `fixed` event,
  every other status none. The advisory ID is the CVE ID (`UBUNTU-CVE-2026-5419` → `CVE-2026-5419`);
  withdrawn records (rejected CVEs) are skipped. A package's `ecosystem_specific.ubuntu_priority`
  overrides the record's priority.
