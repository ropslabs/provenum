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
  - it lacks a release that the last good import had. Exception, with the endoflife.date import
    (decided 2026-12-07): a release whose support end, per fresh EOL data, has been reached is
    expected to leave. That import is accepted without `--force`, and the release's hosts go to
    `os-migration`. Without fresh EOL data, the release counts as unexpectedly missing.
    Implemented 2026-12-07: "fresh" is the `endoflife` feed within its staleness limit (72 h);
    the support end per distribution is set in `internal/server/feeds/eol_map.yaml` (Debian: end
    of LTS); the accepted import is audited as `feed.release-ended`; the record-count rule allows
    for the releases that left ([feeds.md](../feeds.md#releases-at-their-support-end)).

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
  way as a download.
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
