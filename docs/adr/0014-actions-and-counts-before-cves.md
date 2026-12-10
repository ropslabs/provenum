# ADR 0014: levels 0 and 1 show actions and counts, single CVEs from level 3

- Status: accepted (2026-12-10)
- Date: 2026-12-10
- Amends: ARCHITECTURE §5.3 (KEV without a fix on the summary) and §6 (levels)

## Context

Provenum must not become another scanner that lists every CVE. The guiding sentence says so,
and the four levels of progressive disclosure (ARCHITECTURE §6) exist for it. But nothing states
which level may name a single advisory. Some outputs already do on levels 0 and 1, and nothing
measures how far the actions condense the findings.

## Decision

### Principle

- **Level 0 (summary) and level 1 (action queue) show only actions and counts.** They name
  packages, hosts (or their number), priorities and the reasons for them ("in CISA KEV", "EPSS
  0.92", "used by nginx.service"), but no single CVE or other advisory ID.
- **Level 2 (affected assets)** shows the targets of an action and what changes there, with
  advisory counts.
- **Single advisories start at level 3 (evidence)**: IDs, tracker state, exact versions, links.
- This applies to every interface (UI, CLI, MCP) and to the API responses of these levels, not
  only to their rendering: an AI agent reads the JSON.

### Measure

The M3a acceptance records, on the snapshot host: open findings → actions by priority, plus the
size of the watchlist and the unconfirmed count (`tools/testvm/hetzner/ACCEPTANCE.md`, step M).
The figure goes into `docs/benchmarks.md`, and into the README once measured. It is taken
again whenever matching or grouping changes substantially.

## Consequences

Outputs today that name single advisories on levels 0 and 1. Changes 1 to 3 follow from the
principle; change 4 was decided with it. All four are made in M3a:

1. **Summary: known exploited without a fix** (`kev_without_fix`, ARCHITECTURE §5.3) lists each
   CVE with its KEV name, CISA's required action and notes. Level 0 shows it as a count
   per source package with the hosts ("2 known exploited vulnerabilities without a fix in
   openssl, on 3 hosts"). The CVEs, CISA's required action and notes move to level 3, the
   evidence of those watchlist entries. "No fix is not no urgency" stays: the line stays
   prominent and first.
2. **Action title "closes CVE-…"** when an action closes exactly one CVE. It becomes "closes 1
   CVE", like every other count.
3. **Summary JSON** lists advisories in `not_installable` and in the security support sections.
   They become counts.
4. **Watchlist** (its own view, `--watchlist`) lists up to five advisories per package.
   It shows counts per package by default, and the IDs with `--raw`, like the evidence.

Level 2 (`provenum actions show`, `GET /api/v1/actions/{id}` without `evidence`) already names
no single advisory. Until the changes are made, the outputs above are known deviations from the
principle.

## Implementation (2026-12-10)

Changes 1 to 4 are made, for the API, the CLI and the web UI at once (`docs/actions.md`):

1. `kev_without_fix` in the summary counts per source package (`packages`: advisories, hosts, why,
   known ransomware use). The CVEs with CISA's texts are in `GET /api/v1/watchlist?raw=true`
   and `provenum actions --watchlist --raw`.
2. "closes 1 CVE".
3. The security support sections count their open advisories.
4. The watchlist counts per package; `?raw=true` and `--raw` add the IDs.

The principle reached two more outputs, not listed above:

- **Reasons** of an action (levels 1 and 2) named each advisory ("CVE-…: in CISA KEV since …",
  "not closed: CVE-…"). They now count the advisories with the same basis, the strongest first
  ("2 CVEs: in CISA KEV since … (490 of 490 hosts)"), and those not closed per cause.
- **Level 2 details** of `service-restart` and `apt-sources` targets listed the advisories that
  wait ("cron.service: … (CVE-…)", "fixes waiting: openssl (CVE-…)"); they count them.

The unconfirmed list (`--unconfirmed`, `GET /api/v1/unconfirmed`) keeps its IDs and tracker
links: it is a list for review, which means looking each one up; the summary counts it.
