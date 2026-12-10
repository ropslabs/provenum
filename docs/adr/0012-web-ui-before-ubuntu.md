# ADR 0012: the web UI (M4) comes before Ubuntu (M3b)

- Status: accepted (changes the milestone order in `docs/ROADMAP.md`; amends the "M4" references
  of ADR 0008, ADR 0009 and ADR 0011); amended 2026-12-08 (containers and the restart gap move to
  M3b, below) and 2026-12-10 (M4 starts before the M3a acceptance, below)
- Date: 2026-12-07

## Context

The roadmap had M3 (feeds, matching, actions: M3a Debian, then M3b Ubuntu) before M4 (minimal web
UI). M4 also held the v0.1 release items. The user wants to see the web UI earlier. Ubuntu support
is independent of the UI: the UI shows actions, findings, reasons and coverage gaps, which the
server provides for any ecosystem.

## Decision

- New order: **M3a** (Debian complete: tracker, matcher, kernel, EOL, actions, `provenum
  actions`, the acceptance on the snapshot host) → **M4** (web UI, first for Debian) → **M3b**
  (Ubuntu) → **v0.1 release**.
- The v0.1 release conditions do not change: v0.1 is released only when M3a, M4 and M3b are
  complete, including the acceptance of each. The release items that were part of M4 (README
  quickstart with screenshots, the first GitHub release with signed binaries, `.deb` and SBOM,
  branch protection, the tracker licence, arm64 on real hardware) move to a section "v0.1
  release" after M3b. Where ADR 0008, 0009 and 0011 say "the v0.1 release (M4)", that section is
  meant.
- The M3 acceptance is split by distribution:
  - M3a: the Debian recall run on the snapshot host (including the kernel and the `uname -v`
    check), no EOL action for distro-packaged software of a supported release, summary and queue
    < 200 ms at loadgen scale, and the **Debian part of the hand-checked sample**: about 25
    Debian findings verified against the Debian Security Tracker with 0 false positives caused by
    backports, about 10 of them re-checked by the user. This happens before the web UI
    (decided 2026-12-07).
  - M3b: the Ubuntu recall run with the pinned `ubuntu:24.04` image, and the Ubuntu part of the
    sample (about 25 findings, about 10 re-checked by the user).
- The M4 acceptance is met on Debian hosts. M3b then adds what Ubuntu needs in the UI.

## Consequences

- The UI is built against Debian data only. To avoid rework, it treats ecosystems, states, reasons
  and data sources as data from the API, not as fixed Debian cases:
  - reasons are shown as the server sends them (Ubuntu adds "fix only via Ubuntu Pro");
  - finding and action states come from the API (Livepatch makes kernel findings `unconfirmed`);
  - data source credits come from the feed list (`provenum feeds`), so that Canonical's data
    (CC BY-SA 4.0, attribution required) is credited when M3b adds it.
- M3b gets UI items of its own: the credit for Canonical's data and a check of the Ubuntu-specific
  reasons and states in the UI.
- The M4 acceptance ("what do I do today and why?" from the home screen; install to first action
  in < 15 minutes on a fresh Debian 12 VM, nothing installed on the scanned hosts) needs no Ubuntu
  host.
- Ubuntu hosts already scanned show "no advisory data for Ubuntu …" as a coverage gap in the UI
  until M3b, as they do in the CLI today.

## Amendment (2026-12-08): containers and the restart gap move to M3b

Context: to reach the web UI sooner, the user moved two M3a items that are not needed to check the
Debian matcher on hosts.

Decision:
- Moved from M3a to M3b:
  - container package matching for Debian-based images, and the container action kinds
    `image-refresh` and `image-rebuild`;
  - "restart needed" for upgrades before the first scan (process start times and
    `/var/log/dpkg.log`, ADR 0010).
- Both stay required for the v0.1 release, which still needs M3a, M4 and M3b complete.
- The M3a acceptance keeps the rest: the snapshot-host recall run (including the kernel and the
  `uname -v` check), no EOL action for distro-packaged software of a supported release, summary
  and queue < 200 ms at loadgen scale, and the hand-checked sample of about 25 Debian findings,
  now **host findings only**, without container findings. It needs two VMs: the server and the
  Debian 12 snapshot host.
- The M3b acceptance adds what moved: container findings of Debian- and Ubuntu-based images on a
  test host with running containers, and a restart gap case (a service started before an upgrade
  that happened before the first scan).

Consequences:
- M4 is built without container actions. The UI already treats action kinds as data from the API
  (above), so they appear without rework; M3b checks them in the UI.
- Until M3b, containers are inventoried (workloads, packages) but not matched; their hosts do not
  show container findings, and the summary says nothing about them. `docs/` must not claim
  otherwise.
- Until M3b, a service that was started before an upgrade installed before the first scan is not
  reported as needing a restart (the known gap of ADR 0010).

## Amendment (2026-12-10): M4 starts before the M3a acceptance

Context: ADR 0013 step 2a met every load target (1,000 hosts: 246 MB peak memory, summary and
queue p95 under 100 ms, full rematch 37.5 s, `docs/benchmarks.md`). The M3a acceptance needs the
two VMs, which the user recreates later. The user wants a visible web UI as early as possible, and
a first look at it with real hosts during the acceptance.

Decision:
- M4 starts now, before the M3a acceptance on the VMs. Its **step 1** is the first visible stage:
  the React app embedded in `provenum`, a password login with a session cookie, level 0 (summary)
  and level 1 (action queue) against the existing API, served by `make demo` for a browser.
  Levels 2 and 3, login details and polish follow step 1.
- The M3a acceptance (snapshot-host recall run, kernel build check, no EOL action for a supported
  release, the hand-checked Debian sample, load) runs on the VMs after M4 step 1, together with a
  first look at the UI with real hosts. It is unchanged in content, and still required before the
  v0.1 release; the M4 acceptance still needs Debian hosts.
- ADR 0013 step 2b (asset sources, the join, the history, finding keys, the rows kept for a
  restart with the "oldest loaded version" rule and its two tests) moves after M4 and before
  M3b; the open M3a item "recompute only the hosts of a feed delta" (ADR 0013 step 3) moves with
  it. Both are internal and not needed by the UI.
- From now on, improvements that do not block the next visible step are recorded in
  `docs/ROADMAP.md` instead of being made at once.

Consequences:
- The UI is first built against the demo hosts (Docker containers) and the loadgen fleet; real
  hosts come with the M3a acceptance. Where real data shows a gap in the UI, it is fixed then.
- The UI shows titles and reasons as the API sends them. Until the API changes of ADR 0014 (an
  open M3a item) are done, action titles and reasons at level 1 still name single advisories;
  those changes bring the CLI and the UI to counts at once.
