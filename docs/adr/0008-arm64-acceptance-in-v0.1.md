# ADR 0008: arm64 on real hardware is a v0.1 release criterion, not an M2 one

- Status: accepted (changes the M2 and M4 acceptance in `docs/ROADMAP.md`; since ADR 0012 the
  criterion is in the section "v0.1 release", after M3b)
- Date: 2026-12-06

## Context

The M2 acceptance asks for one of the three real target hosts to be arm64. The test VMs in
`tools/testvm/hetzner` were to use a Hetzner cax11 for that. Hetzner has had no ARM capacity in
any location since early December 2026. The M2 acceptance run (2026-12-05/06) therefore met every
other criterion on x86 only (Debian 12, Debian 13, Ubuntu 24.04).

Waiting for capacity would block M3, although M3 does not depend on arm64. Nothing users can
install has been released yet. arm64 matters first with v0.1 (M4), the first release that ships
arm64 binaries and `.deb` packages.

What is covered for arm64 today:
- CI cross-builds both binaries and both packages for arm64.
- The temporary mode's choice of the collector by architecture has unit and integration tests.

Neither has run on arm64 hardware yet.

## Decision

- The arm64 criterion moves from M2 to the v0.1 release (M4). M2 is complete without it.
- Before v0.1 is released, a run on real arm64 hardware must pass. Emulation does not count. Any
  provider will do: a Hetzner cax11 once there is capacity, or a comparable arm64 VM. The run
  covers at least:
  - an arm64 target in SSH installed mode (arm64 `provenum-collect` `.deb` via the Ansible role)
    and in SSH temporary mode with `/tmp` noexec, scanned `ok` and leaving nothing behind (steps
    2–4 of `tools/testvm/hetzner/ACCEPTANCE.md`);
  - the arm64 `provenum` server package: installed, initialised and started on the arm64 VM, with
    `provenum login` and one scan working.
- The x86 server VM may stay x86 for the run.

## Consequences

- M3 can start now. The roadmap says where the open check now lives.
- v0.1 cannot be released with arm64 packages until the run has passed. If no arm64 hardware is
  available by then, v0.1 ships without arm64 packages rather than with untested ones.
- An arm64 CI job (GitHub's arm64 runners) can add continuous coverage. It does not replace the
  run on a real host with systemd, sudo and SSH.

## Amendment (2026-12-21): arm64 is shipped as not tested

v0.1 supports and tests linux/amd64 only; arm64 builds are shipped but not tested. The test VMs
are x86 (CPX), so the run cannot be done. This replaces the rule above that v0.1 ships no arm64
packages without the run. The run stays the condition for calling arm64 tested; it is under
"Later" in `docs/ROADMAP.md`.
