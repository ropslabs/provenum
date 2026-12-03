# ADR 0004: Agentless by default, agents when needed

- Status: accepted
- Date: 2026-12-01

## Context

The first architecture draft required a permanent agent on every host. For adoption this is the
biggest hurdle: nobody rolls out a new root service to production servers just to evaluate an
unknown open-source tool, and teams without configuration management would have to install it
on hundreds of hosts by hand. Provenum is not a real-time monitoring tool — detecting a package
change after minutes instead of seconds is acceptable.

## Decision

- Collection is **transport-independent**. All modes run the same collectors via
  `provenum collect` and deliver the same snapshot schema. (Since ADR 0006 this is the separate
  binary `provenum-collect`.)
- Modes, chosen per host: **SSH temporary** (evaluation, no installation), **SSH installed**
  (recommended agentless production mode: package installed, server key pinned to a forced
  command, single-command sudoers rule), **Upload** (any tool posts a snapshot with a host-bound
  `ingest` token), **Agent** (optional, later).
- SSH pull and upload are built first (M2). Agent mode (enrollment, mTLS, event triggers) is
  built right before remediation, which depends on it.
- **Remediation is agent-only.** SSH access stays read-only by design; the signed-job /
  verifying-executor model needs a local component.
- `provenum hosts import --ansible` and an Ansible role `provenum_target` lower the setup effort.

README tagline: *No agents required. Agents supported when needed.*

## Consequences

- Smaller first server milestone (no CA, enrollment, mTLS, host-side scheduling).
- The server needs network reach to hosts in SSH mode; unreachable networks use upload or agent.
- A central SSH key is a high-value secret → forced command + encrypted storage + strict host
  key checks are mandatory, and the temporary mode is documented as evaluation-only.
- No event-driven detection in agentless modes; `provenum scan` triggers an immediate run.
