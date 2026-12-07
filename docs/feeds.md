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

`endoflife` holds the release cycles of every product on endoflife.date (about 490 products, a
3 MB download): release date, LTS, the end of active support, the end of life, the end of extended
support, and the latest version. Provenum uses it for the support end of distribution releases,
and later for upstream software and container images ([ROADMAP](ROADMAP.md)). Which product and
which date count is set in `internal/server/feeds/eol_map.yaml`:

| Distribution | Product | Support ends with | Not counted |
|---|---|---|---|
| Debian | `debian` | `eolFrom`, the end of LTS: LTS counts as supported | ELTS, which counts only on hosts with Freexian's ELTS sources ([ADR 0009](adr/0009-advisory-sources.md)) |
| Ubuntu | `ubuntu` | `eolFrom`, the end of standard security maintenance | ESM (Ubuntu Pro), decided with Ubuntu support (M3b) |

The import is rejected when a product of `eol_map.yaml` is missing from the data, even with
`--force`: a renamed product would otherwise end the support checks silently.

`debian-security-support` and FIRST EPSS follow in M3 ([ROADMAP](ROADMAP.md)). Sources and licences: [ADR 0009](adr/0009-advisory-sources.md).

The server needs outbound HTTPS to these hosts. It honours `HTTPS_PROXY` and `NO_PROXY`.

## Credits

Provenum credits the publisher of every feed wherever it shows their data: in
`provenum feeds`, in these docs, and in the web UI (M4).

- **CISA Known Exploited Vulnerabilities Catalog**, Cybersecurity and Infrastructure Security
  Agency, [www.cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), CC0 1.0.
- **Debian Security Tracker**, Debian Security Team,
  [security-tracker.debian.org](https://security-tracker.debian.org/tracker/). The data carries no
  licence statement; the project has asked the Debian Security Team (ADR 0009). Until then, every
  Provenum server downloads it itself, and the offline export leaves it out.

- **endoflife.date**, endoflife.date contributors, [endoflife.date](https://endoflife.date), MIT.

FIRST EPSS is added here with its feed.

## Freshness

```
$ provenum feeds
FEED            STATE  DATA FROM             CHECKED  RECORDS
kev             ok     2026-12-04 18:49 UTC  12m ago  1814
debian-tracker  ok     2026-12-07 10:51 UTC  12m ago  151175
endoflife       ok     2026-12-07 00:08 UTC  12m ago  9506

Data sources:
  kev             CISA Known Exploited Vulnerabilities Catalog, www.cisa.gov (CC0 1.0)
  debian-tracker  Debian Security Tracker, security-tracker.debian.org (no licence stated, see ADR 0009)
  endoflife       endoflife.date, endoflife.date contributors (MIT)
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
- a distribution release that the last good import had is missing (advisory feeds). Only the
  releases that are imported count: with `releases` configured, a release that is no longer
  configured is not missing. A release whose support has ended is not missing either
  ([below](#releases-at-their-support-end)).

The last two rules can be overridden when the change is real, for example when the source
dropped a retired release: `provenum feeds sync --force FEED`. The override is written to
the audit log. Malformed data and exceeded limits are never accepted.

### Releases at their support end

When Debian ends a release's support (LTS included), the tracker drops its security suite, and
the release leaves the import. This is expected, so the import is accepted without `--force`
when fresh endoflife.date data says the release's support has ended:

- the `endoflife` feed has data, and its last successful check is within its staleness limit
  (72 hours);
- the release's codename is in that data (`trixie` matches Debian 13 "Trixie");
- its support end ([table above](#feeds)) is today or earlier. When endoflife.date has no date,
  its own end-of-life flag counts.

The audit log records the accepted import as `feed.release-ended` by `provenum`, with the reason
for each release. The rule for the record count allows for the releases that left: with one of
two releases gone, about half of the records are expected.

Any other missing release is rejected, and the error says why, for example:

```
releases missing that the last good import had: trixie (trixie: debian 13 is supported until 2030-06-30 per endoflife.date)
```

The other reasons: the endoflife.date data is stale, there is none yet, or the release is not in
it. Should the tracker drop a release a few days before the date endoflife.date gives, the
import is rejected until that date, or until it is forced.

A forced import without a release does not mark that release's findings as fixed or closed: its
hosts get the coverage gap "no advisory data", or `os-migration` when support has ended
([ADR 0010](adr/0010-finding-states-priority-kernel.md)).

## Disk space

Only the current generation of a feed is kept. The previous one is deleted after every accepted
import, and a rejected import is deleted right away. During an import, the database holds two
generations of the feed; SQLite reuses the freed space for the next import, so the database does
not grow with every import. With bookworm and trixie, the Debian tracker takes about 17 MB.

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
    endoflife:
      interval: 24h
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
  data older than the server's current data is rejected. `--force` accepts a feed that fails only
  a plausibility rule; it is written to the audit log.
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
