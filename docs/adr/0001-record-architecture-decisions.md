# ADR 0001: Record architecture decisions

- Status: accepted
- Date: 2026-12-02

## Context

Provenum has one maintainer, and most code is written together with an AI coding agent. Both
need a reliable record of *why* the system looks the way it does, so that later changes do not
silently undo earlier decisions. `docs/ARCHITECTURE.md` describes the current design but not
the reasoning or the alternatives that were rejected.

## Decision

- Record every significant design decision as a short ADR in `docs/adr/NNNN-title.md`,
  numbered sequentially, using the sections: status, date, context, decision, consequences.
- "Significant" means: it changes `docs/ARCHITECTURE.md`, a core principle in `CLAUDE.md`,
  roadmap scope, the snapshot schema, a security property, or adds a major dependency.
- ADRs are immutable once accepted. A changed decision gets a new ADR that marks the old one as
  `superseded by NNNN`.
- Keep ADRs short (one page). Details belong in code comments or `docs/`.

## Consequences

- Reviewers and the AI agent can check a proposed change against recorded decisions.
- Small overhead per decision; in exchange, fewer re-discussions of settled questions.
