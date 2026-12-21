# Feeds

The Provenum server downloads vulnerability and end-of-life data itself and keeps it locally.
Matching never calls the network. Feed data is untrusted input
([ADR 0011](adr/0011-feed-data-is-untrusted.md)). A broken or incomplete download costs
freshness, which is shown, never findings.

## Feeds

| Feed | Name | Source | Checked every | Stale after | Licence |
|---|---|---|---|---|---|
| CISA Known Exploited Vulnerabilities | `kev` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | 6 h | 48 h | CC0 1.0 |
| Debian Security Tracker | `debian-tracker` | `https://security-tracker.debian.org/tracker/data/json` | 6 h | 48 h | none stated ([ADR 0009](adr/0009-advisory-sources.md)) |
| endoflife.date | `endoflife` | `https://endoflife.date/api/v1/products/full` | 24 h | 72 h | MIT |
| FIRST EPSS | `epss` | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | 6 h | 72 h | free, attribution requested |
| Debian security support limitations | `debian-security-support` | `https://salsa.debian.org/debian/debian-security-support/-/archive/master/debian-security-support-master.tar.gz` | 24 h | 7 days | GPL-2.0-only |
| Ubuntu security data (Canonical OSV) | `ubuntu-osv` | `https://security-metadata.canonical.com/osv/osv-all.tar.xz` | 6 h | 48 h | CC BY-SA 4.0 |

`debian-tracker` is Provenum's only source of Debian advisories: per release and source package,
the status (`resolved`, `open`, `undetermined`), the fixed version, the urgency and the no-dsa
note. Advisories without a CVE ID yet (`TEMP-…`) are kept under their own ID.

Only the releases Provenum matches are imported. By default these are the releases with
security support in the tracker's own data, the ones with a `<codename>-security` suite:
bookworm and trixie on 2026-12-07, not forky (testing) and sid (unstable). When Debian releases a
new stable version or ends a release's security support, the list follows the data without a
code change. `feeds.sources.debian-tracker.releases` sets the list explicitly instead
([Configuration](#configuration)). For bookworm and trixie: about 150,000 rows, a 16 MB download
(gzip), imported in about six seconds.

### ubuntu-osv

`ubuntu-osv` is Provenum's source of Ubuntu advisories: Canonical's data in the OSV format, one
`UBUNTU-CVE` record per CVE with Ubuntu's status in every release. Per release, source package and
CVE it keeps the fixed version (none while unfixed: Canonical's needed, deferred, ignored, pending
and needs-triage look the same in the data), Ubuntu's priority (`critical` to `negligible`), and
whether the row comes from the standard archive or from Ubuntu Pro's ESM archives (`Ubuntu:Pro:…`).
Withdrawn records (rejected CVEs) are left out. Ubuntu hosts are matched against it, the kernel
not yet ([findings.md](findings.md#ubuntu-hosts)).

Imported releases, by default: **20.04, 22.04, 24.04 and 26.04**, each with its standard and its Pro
rows. 20.04's standard maintenance ended in 2025; it is matched through its Pro data together
with the fixes its standard archive received before. The data does not say which releases are
supported (it still lists 14.04 to 18.04), so a new LTS release needs a Provenum update or
`feeds.sources.ubuntu-osv.releases` ([Configuration](#configuration)). Not imported: interim
releases (25.10, 26.10), and the FIPS, Realtime and NVIDIA BlueField kernels; hosts running those
get a visible coverage gap, never "up to date" (ROADMAP M3b).

The download is a 73 MB `tar.xz` that holds **15 GB** of JSON (2026-12-18), almost all of it kernel
CVEs listing every binary package of every kernel variant. It is read as a stream and never
unpacked to disk, and imported only when it changed (`ETag`); an import takes about two minutes
of one core. The kernel is kept as one row per release, CVE and archive with every kernel variant
Canonical lists for it (`linux`, `linux-aws`, `linux-hwe-6.8`, …; a source counts as a kernel when
it builds a `linux-image-*` package). A variant missing from a CVE's list means no data for it,
never "not affected". The default releases give about 120,000 rows and 89,000 kernel rows.

### debian-security-support

`debian-security-support` is the Debian Security Team's list of source packages whose security
support is limited (`limited`: for example only for trusted content) or ends before the release's
(`non-supported`, with the last supported version and the date when stated), one file per
release (`security-support.deb12`, …). Provenum fetches the repository archive, a 50 KB download
with all releases (11 to 14, 161 entries on 2026-12-08), so a new release needs no code change. A
package name may be a pattern (`golang.*`); the first matching line of a release decides, and
`supported` lines are exceptions to patterns. How matched hosts show it: [findings.md](findings.md#security-support-of-single-packages).

**Deliberate deviation from Debian's `check-support-status`:** a `non-supported` line without a
date (seven in bookworm's list on 2026-12-08: `lxd`, `wolfssl`, …) counts as ended, with the date
shown as "not stated". Debian's script reports nothing for such a line, since its date comparison
fails on it; the line's status is not in doubt, so Provenum shows the package like one whose date
has passed (decided 2026-12-09).

### endoflife.date

`endoflife` holds the release cycles of every product on endoflife.date (about 490 products,
9,506 cycles, a 3 MB download): release date, LTS, the end of active support, the end of life,
the end of extended support, and the latest version. Provenum uses it for the support status of
each host's OS release ([findings.md](findings.md#support-of-the-os-release)), and later for
upstream software and container images ([ROADMAP](ROADMAP.md)).

endoflife.date names three dates per cycle. What they mean differs per product (their own labels,
checked on 2026-12-07):

| endoflife.date field | Debian | Ubuntu |
|---|---|---|
| `eoasFrom` (end of active support) | End of regular security support by the Debian Security Team ("Debian Security Support") | End of hardware and maintenance updates ("Hardware & Maintenance") |
| `eolFrom` (end of life) | End of **Debian LTS** ("Debian LTS") | End of **standard security maintenance** ("Maintenance & Security Support") |
| `eoesFrom` (end of extended support) | End of Freexian's commercial **ELTS** ("ELTS") | End of **ESM**, Ubuntu Pro ("Expanded Security Maintenance") |

Which date ends a release's support for Provenum is set in `internal/server/feeds/eol_map.yaml`:

| Distribution | Support ends with | Extended support after it |
|---|---|---|
| Debian | `eolFrom`, the end of LTS: LTS counts as supported, as Debian's tracker covers it | ELTS until `eoesFrom`, only on hosts with Freexian's ELTS sources configured ([ADR 0009](adr/0009-advisory-sources.md)): no `os-migration`, gap "ELTS active, no advisory data" |
| Ubuntu | `eolFrom`, the end of standard security maintenance | ESM until `eoesFrom`: not checked yet, so such a release gets no `os-migration`; decided with Ubuntu support (M3b) |

The import is rejected when a product of `eol_map.yaml` is missing from the data, even with
`--force`: a renamed product would otherwise end the support checks silently.

`epss` holds FIRST's EPSS score of every scored CVE (about 420,000, a 2.9 MB gzip-compressed CSV
published daily, imported in about two seconds): the probability of exploitation activity in the
next 30 days and its percentile. The model version and the date of the scores, from the file's
comment line, are kept with the feed state (`provenum feeds --json`: `data_version`,
`data_date`; for `kev` the catalog's `catalogVersion` and `dateReleased`). Priorities use it (a score of at least `alerts.epss_min`, default 0.5, on a package
in use is an alert, P1; [ADR 0015](adr/0015-inventory-first.md), [actions.md](actions.md#priority))
and name the score and its date in their reasons. Stale EPSS data raises nothing.

Sources and licences: [ADR 0009](adr/0009-advisory-sources.md).

The server needs outbound HTTPS to these hosts. It honours `HTTPS_PROXY` and `NO_PROXY`.

## Checked against the live sources

The workflow "Live feeds" runs `make live-feeds` daily: every default feed is synced from its real
source, with the same limits and checks as a server, into a throwaway database. It fails when a
feed is not `ok`, has far fewer records than when its parser was written, or drops more than 1 %
of its records. Nothing is stored or uploaded.

## Credits

Provenum credits the publisher of every feed wherever it shows their data: in
`provenum feeds`, in these docs, and in the web UI (M4).

- **CISA Known Exploited Vulnerabilities Catalog**, Cybersecurity and Infrastructure Security
  Agency, [www.cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), CC0 1.0.
- **Debian Security Tracker**, Debian Security Team,
  [security-tracker.debian.org](https://security-tracker.debian.org/tracker/). The data carries no
  licence statement; the project has asked the Debian Security Team (ADR 0009). Until then, every
  Provenum server downloads it itself, and the offline export leaves it out.

- **Ubuntu security data**, Ubuntu Security Team, Canonical Ltd., in the OSV format,
  [security-metadata.canonical.com/osv](https://security-metadata.canonical.com/osv/), also in
  [github.com/canonical/ubuntu-security-notices](https://github.com/canonical/ubuntu-security-notices),
  [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). Attribution is required. The
  repository's fixtures are unchanged excerpts under the same licence
  (`testdata/feeds/ubuntu-osv/README.md`). An offline bundle carries the data as downloaded, so it
  stays under CC BY-SA 4.0 with this attribution.
- **debian-security-support**, Debian Security Team,
  [salsa.debian.org/debian/debian-security-support](https://salsa.debian.org/debian/debian-security-support),
  GPL-2.0-only. The repository's fixtures are synthetic (ADR 0009).
- **endoflife.date**, endoflife.date contributors, [endoflife.date](https://endoflife.date), MIT.
- **FIRST Exploit Prediction Scoring System (EPSS)**, EPSS Special Interest Group at FIRST,
  [www.first.org/epss](https://www.first.org/epss/). Free to use without registration;
  attribution is requested when EPSS data is used in products. FIRST names no exact wording and
  no licence ([FAQ](https://www.first.org/epss/faq), checked 2026-12-07); Provenum credits EPSS
  with the line above wherever its scores are shown: in `provenum feeds`, here, and with the
  score and its date in the reasons of a priority ("EPSS 0.31 (2026-12-07)").

## Freshness

```
$ provenum feeds
FEED            STATE  DATA FROM             CHECKED  RECORDS
kev             ok     2026-12-04 18:49 UTC  12m ago  1814
debian-tracker  ok     2026-12-07 10:51 UTC  12m ago  151175
endoflife       ok     2026-12-07 00:08 UTC  12m ago  9506
epss            ok     2026-12-07 13:30 UTC  12m ago  420485

Data sources:
  kev             CISA Known Exploited Vulnerabilities Catalog, www.cisa.gov (CC0 1.0)
  debian-tracker  Debian Security Tracker, security-tracker.debian.org (no licence stated, see ADR 0009)
  endoflife       endoflife.date, endoflife.date contributors (MIT)
  epss            FIRST Exploit Prediction Scoring System (EPSS), www.first.org/epss (free; attribution requested)
```

- **STATE:**
  - `ok`;
  - `stale`: no successful check within the feed's staleness limit;
  - `no data`: nothing imported yet.
- **DATA FROM:** the source's `Last-Modified` date.
- **CHECKED:** the last successful check: data imported, or unchanged at the source.
- **RECORDS:** the records imported. Invalid records are skipped and counted.

When the latest attempt failed, a line below the table shows the error. The last good data
stays in use. `provenum feeds --json` prints everything, including the SHA-256 of the
download and the time of the last change.

## Sync

The server checks every feed at its interval and retries a failed feed after 15 minutes. It
sends conditional requests (`If-None-Match`, `If-Modified-Since`). A download with the same
SHA-256 as the current data is not imported again.

`provenum feeds sync [FEED…]` (admin scope) fetches now and waits for the result:

```
$ provenum feeds sync
updated    kev: 1814 records
```

## What is rejected

An import becomes current only after it was read completely and checked. It goes into a new
generation next to the current data, and one transaction switches over. When an import is
rejected, the previous data stays current, the error is recorded, and the server logs a
warning. An import is rejected when:

- the download is not HTTPS, or a redirect leads to plain HTTP or takes more than 5 hops;
- the download or the decompressed data exceeds the feed's size limit;
- the data is malformed or incomplete, for example truncated JSON or a catalog whose own
  count does not match its entries;
- it contains no valid records, or more than half of its records are invalid;
- it has more than 50 % fewer records than the last good import;
- one of its distribution releases has more than 50 % fewer records than in the last good import
  (advisory feeds; each release is compared with its own count).

A missing release is no reason to reject: the other releases are imported, and the missing one is
kept ([below](#releases-missing-from-the-tracker)).

The record-count rules can be overridden when the change is real:
`provenum feeds sync --force FEED`. The override is written to the audit log. Malformed data and
exceeded limits are never accepted.

### Releases missing from the tracker

A release never blocks the others ([ADR 0011](adr/0011-feed-data-is-untrusted.md)). When the
tracker no longer has a release that the last good import had (for example when Debian ends its
LTS and the tracker drops its security suite), the import is accepted without `--force`:

- the other releases are current;
- the missing release's last good data is kept, **frozen**: copied into each new import, with the
  time it went missing. `provenum feeds` shows it:
  ```
  debian-tracker: release bullseye missing from the source since 2026-08-31 06:10 UTC (98d ago); its last good data is kept, out of date
  ```
- its hosts are still matched against the frozen data. An advisory missing from it closes nothing
  (no `advisory_removed`); what the host shows still closes findings: the known fix installed
  (`remediated`), the package removed. They show the gap "advisory data for bullseye is out of
  date: release missing from the Debian Security Tracker since …"
  ([findings.md](findings.md#when-findings-change));
- when its support end per endoflife.date has been reached, its hosts get the support status
  `ended`, which becomes `os-migration` ([findings.md](findings.md#support-of-the-os-release)).

The audit log records the first import without the release as `feed.release-missing` by
`provenum`, with what endoflife.date says about it, for example "bullseye: debian 11 support
ended on 2026-08-31 per endoflife.date", or "trixie: debian 13 is supported until 2030-06-30 per
endoflife.date" (unexpected; the server also logs a warning). A release that comes back is current
again.

**How long frozen data is kept:** as long as at least one active (not archived) host runs the
release. Once no host has run it for 30 days, the next import drops it, audited as
`feed.release-dropped` ("bullseye: no host has run it since 2026-11-02"). Its hosts, should one come
back, get the gap "no advisory data"; their findings stay open.

**Configured releases:** with `releases` configured, a release that is no longer configured is
dropped, not kept. When the server starts with a release selection different from the one the
current data was imported with, it imports its kept download again (after checking its SHA-256),
so the change takes effect right away rather than with the next change of the data.

## Disk space

Only the current generation of a feed is kept. The previous one is deleted after every accepted
import, and a rejected import is deleted right away. During an import, the database holds two
generations of the feed; SQLite reuses the freed space for the next import, so the database does
not grow with every import. With bookworm and trixie, the Debian tracker takes about 17 MB.
`ubuntu-osv` with its default releases takes about 100 MB, and about twice that during an import
(measurements in [benchmarks.md](benchmarks.md#ubuntu-advisory-import)).

## Configuration

In `server.yaml` ([server.md](server.md#configuration)):

```yaml
feeds:
  offline: false            # true: fetch nothing (air-gapped servers)
  contact: ""               # appended to the User-Agent, e.g. "ops@example.org"
  sources:
    kev:
      interval: 6h          # at least 10m
      max_download_mib: 8   # bytes as transferred
      max_size_mib: 8       # bytes after decompression
    debian-tracker:
      releases: []          # empty: the releases with security support; or e.g. [bookworm, trixie]
    ubuntu-osv:
      releases: []          # empty: 20.04, 22.04, 24.04, 26.04; or e.g. [22.04, 24.04]
    endoflife:
      interval: 24h
    epss:
      interval: 6h          # published once a day
```

Set `releases` only to match a release Debian no longer supports with security updates, or one
it does not support yet (testing). Each named release is imported whether or not it has
security support; a named release that is not in the data is logged as a warning.

Every request sends the User-Agent `provenum/<version> (+https://github.com/ropslabs/provenum)`.
With `contact` set, it becomes `provenum/<version> (+https://github.com/ropslabs/provenum;
contact: <contact>)`. Without it, Provenum sends no personal or installation-specific data.

The size limits are about four times the size of each feed when it was added. Raise them
only when `provenum feeds` reports a limit for a feed that really grew.

The last good download of each feed is kept in `<data_dir>/feeds/` for the offline export.
With `feeds.offline: true`, nothing is fetched and `provenum feeds sync` is refused.

## Offline servers

A server without internet access (`feeds.offline: true`) gets its feed data as a bundle from a
server that has it. Both commands need the admin scope.

On the server with internet access:

```
$ provenum feeds export -o feeds.tar
Wrote feeds.tar (210944 bytes, created 2026-12-07 12:00 UTC).
  kev             1814 records  data from 2026-12-04 18:49 UTC  checked 2026-12-07 11:57 UTC
  debian-tracker  left out: the licence of the Debian tracker data is not clarified yet (ADR 0009); Debian hosts get no advisory matching
  endoflife       9506 records  data from 2026-12-07 00:08 UTC  checked 2026-12-07 11:57 UTC
  epss            420485 records  data from 2026-12-07 13:30 UTC  checked 2026-12-07 11:57 UTC
```

Copy the file to the offline network, then:

```
$ provenum feeds import feeds.tar
Bundle created 2026-12-07 12:00 UTC, provenum v0.1.0.
updated    kev: 1814 records
left out   debian-tracker: the licence of the Debian tracker data is not clarified yet (ADR 0009); Debian hosts get no advisory matching
```

- **What is in a bundle:** each feed's last good download, exactly as it came from the source,
  and a manifest with the SHA-256 sum, size, source date and when the exporting server last
  confirmed the data. The bundle is a plain tar file.
- **Checks:** `provenum feeds export` verifies the file before it keeps it. `provenum feeds import`
  is checked by the server completely (manifest, sizes, SHA-256 sums) before anything is imported.
  A damaged bundle changes nothing. Each feed is then imported like a download, with the same
  size limits, parser and plausibility rules ([What is rejected](#what-is-rejected)). In addition,
  a feed's data is replaced only when the bundle's data is shown to be at least as new, by the best
  evidence both have: the date the data gives itself (`kev`: the catalog's `dateReleased`; `epss`:
  the date of the scores), else the source's `Last-Modified`, else when each was last confirmed
  current at the source (the bundle's checked time against the server's last successful check;
  endoflife.date and the debian-security-support archive send no `Last-Modified`). Older data is
  left out with the reason, and the feed is `unchanged`, for example
  `unchanged  endoflife: current data newer: the data was last confirmed at the source on
  2026-12-12 20:00:00 UTC, so it is older than the current data, confirmed on 2026-12-13 12:55:00
  UTC (the source gives no date for its data) (to import it anyway: provenum feeds import --force)`.
  This is not a feed error: the feed's status stays as it was, an earlier error included, and the
  command does not fail for it. `--force` accepts a feed that fails only a plausibility rule or this
  check; it is written to the audit log.
- **Freshness:** a feed's freshness starts when the exporting server last checked it, not at the
  import. An old bundle shows as `stale`.
- **Trust:** the SHA-256 sums detect a damaged or altered file, but not one whose manifest was
  rewritten too. Import only bundles from a server you trust, and move them the way you move
  other software into the offline network. Signed bundles are planned ([ROADMAP](ROADMAP.md), Later).
- **Archive entries:** the import reads only `manifest.json` and the files the manifest names
  (`feeds/<name>.data`). It never creates a file from a name in the archive. Any other entry, path
  (`../`, absolute, `./`), link, device, directory or a name that appears twice rejects the whole
  bundle.
- **Debian tracker:** left out of bundles until the licence of its data is clarified
  ([ADR 0009](adr/0009-advisory-sources.md)). An offline server says so in `provenum feeds`. With the
  matcher (M3a), its Debian hosts get the coverage gap "Debian advisory data not in the offline
  bundle", never "no findings". A bundle that contains tracker data is refused.
- An offline server can export its imported data again, for a further network.
