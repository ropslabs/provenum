# ADR 0014: levels 0 and 1 show actions and counts, single CVEs from level 3

- Status: accepted (2026-12-10); the watchlist change (consequence 4) is proposed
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
principle and are made in M3a; change 4 is proposed:

1. **Summary: known exploited without a fix** (`kev_without_fix`, ARCHITECTURE §5.3) lists each
   CVE with its KEV name, CISA's required action and notes. Level 0 shows it as a count
   per source package with the hosts ("2 known exploited vulnerabilities without a fix in
   openssl, on 3 hosts"). The CVEs, CISA's required action and notes move to level 3, the
   evidence of those watchlist entries. "No fix is not no urgency" stays: the line stays prominent and first.
2. **Action title "closes CVE-…"** when an action closes exactly one CVE. It becomes "closes 1
   CVE", like every other count.
3. **Summary JSON** lists advisories in `not_installable` and in the security support sections.
   They become counts.
4. **Watchlist** (its own view, `--watchlist`) lists up to five advisories per package.
   Proposed: counts per package by default; the IDs with `--raw`, like the evidence.

Level 2 (`provenum actions show`, `GET /api/v1/actions/{id}` without `evidence`) already names
no single advisory. Until the changes are made, the outputs above are known deviations from the
principle.
