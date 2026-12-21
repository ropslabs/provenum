# ADR 0011: Feed data is untrusted input

- Status: accepted
- Date: 2026-12-06

## Context

Feeds come from third parties over the network. Several things can go wrong:
- A compromised or broken mirror, or a truncated download.
- A format change, or a feed that is empty for a day.

If such data replaced the stored data, findings would silently disappear, the worst kind of false
"fixed" (principle 8). The Debian tracker's JSON alone is 98 MB (ADR 0009).

## Decision

- **Transport:**
  - HTTPS only. Redirects only to HTTPS, at most 5.
  - Per-feed timeouts.
  - Conditional requests (`If-None-Match`, `If-Modified-Since`): an unchanged feed is not
    downloaded or parsed again.
- **Size limits per feed.** Separate limits for the download and for the decompressed data. The
  defaults are about 4× today's size, and each is configurable. Above a limit, the fetch fails;
  nothing is parsed.
- **Parsing:**
  - Streaming parsers with explicit limits on nesting, string length and record count.
  - Every version is parsed with the matching version scheme. An invalid record is dropped and
    counted, and does not stop the import.
  - Strings from feeds are stored as data and escaped on output. They are never interpreted.
- **Fuzz tests per parser** (`go test -fuzz` targets, seeded with the fixtures). CI runs each one
  briefly. A parser must never panic, and never exceed its limits.
- **The last good data stays.** An import is written to a staging table and checked. Only then
  does it replace the current data, in one transaction. It is rejected, and the previous data kept,
  when:
  - it fails to parse;
  - it exceeds a limit;
  - it drops more than a configured share of records (default: more than half fewer records than
    the last good import);
  - one of its releases (feeds with releases) has more than that share fewer records than in the
    last good import; each release is compared with its own count.

  **A release never blocks the others** (decided 2026-12-07, replacing the rule that a missing
  release rejects the import, and the first exception for releases at their support end, which
  existed for one day). When an import lacks a release that the last good import had, the other
  releases are imported as usual. The missing release's last good data stays, **frozen**: its rows
  are copied into the new generation, and the feed state records since when it is missing. It is
  shown as out of date ("release missing from tracker since …") in `provenum feeds` and as a gap of
  its hosts, which are still matched against it. An advisory missing from the frozen data closes
  nothing (no `advisory_removed`); `remediated` depends only on the host, so a host with at least
  the known fixed version installed closes the finding, frozen data or not (likewise a removed
  package). When its support end per fresh endoflife.date data has been reached, its hosts go to
  `os-migration`. No `--force` is needed in either case; `--force` remains only for the
  record-count rules. The first import without the release is audited as `feed.release-missing`,
  with what endoflife.date says about it.

  **Retention (decided 2026-12-07):** frozen data is kept as long as at least one active (not
  archived) host runs the release. Once no host has run it for 30 days, the next import drops it
  (audited as `feed.release-dropped`). A release that the configuration no longer selects is
  dropped, not kept; when the server starts with a changed selection, it imports the kept
  download again, so that the change takes effect without waiting for new data
  ([feeds.md](../feeds.md#releases-missing-from-the-tracker)).

  A rejected import is recorded in `last_error`, and the server logs a warning.
- **Freshness per feed:** `last_attempt`, `last_success`, `last_error`, the source's
  `Last-Modified`, and record counts. It is visible in `provenum feeds` and later in the UI. Each
  feed has a staleness limit, for example 2 days for the advisory feeds. A stale feed is shown on
  the summary. Stale advisory data never resolves findings.
- **User-Agent:** `provenum/<version> (+https://github.com/ropslabs/provenum)`. Operators can add a
  contact with `feeds.contact` in `server.yaml`, appended as `; contact: <value>`. By default,
  Provenum sends no personal or installation-specific data.
- **Offline:** with `feeds.offline: true` nothing is fetched. `provenum feeds export` writes a
  bundle with a manifest and SHA-256 sums. `provenum feeds import` checks it in exactly the same
  way as a download. *Amended 2026-12-21:* it replaces a feed's data only when the bundle's data is
  shown to be at least as new, by the best evidence both have: the data's own date, else the
  source's `Last-Modified`, else when each was last confirmed current at the source; otherwise the
  feed stays unchanged, with the reason, and this is not a feed error
  ([feeds.md](../feeds.md#offline-servers)). Comparing only
  `Last-Modified` let an older bundle replace endoflife.date data, which has none.
- **No Debian tracker data in the offline bundle** until the licence of that data is clarified
  (ADR 0009; decided 2026-12-06, a v0.1 release item, section "v0.1 release" since ADR 0012). The manifest lists the feed as
  omitted, with the reason. On a server that imports such a bundle, the Debian advisory feed is
  missing and shown as a coverage gap ("Debian advisory data not in the offline bundle"), never as
  "no findings".

## Consequences

- A bad day at a feed costs freshness, which is visible, never findings.
- Every new feed needs limits, a fuzz target, a staleness limit and a plausibility rule before it
  is merged.
- Until the tracker licence is clarified, an offline (air-gapped) server has no Debian advisory
  data, and says so.
