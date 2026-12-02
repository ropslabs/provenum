# ADR 0002: Clean rebuild instead of evolving x3f

- Status: accepted
- Date: 2026-12-02

## Context

Provenum's predecessor is `x3f` (github.com/ropslabs/x3f). Three things changed:

1. **Focus.** x3f was originally built around Web3 infrastructure (Ethereum nodes). The real
   operational pain lies elsewhere: keeping Linux operating systems, containers and systemd
   services secure and current across a fleet.
2. **Core principles.** The new principles — actions instead of CVEs as the primary unit,
   transport-independent collection with agentless by default (ADR 0004), and an explicit
   per-asset, per-collector coverage model ("unknown is not absent") — do not fit x3f's
   existing structure. Retrofitting them would touch nearly every part of the code base.
3. **Identity.** A new name and a new repository make the change of scope visible to users
   and contributors.

## Decision

- Build Provenum as a **clean rebuild** in a new repository under a new name.
- Do **not** port x3f wholesale. Individual pieces of x3f code may be reused only after an
  explicit review and maintainer approval, and must then meet Provenum's standards
  (tests, fixtures, injectable dependencies, no cgo).
- x3f will be archived.

## Consequences

- No legacy constraints on the domain model, snapshot schema or storage layout.
- No migration path from x3f data; x3f users start fresh.
- Some groundwork has to be written again; the milestone plan in `docs/ROADMAP.md` accounts for it.
