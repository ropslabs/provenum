---
name: drill
description: The emergency drill (ACCEPTANCE W5) and its record — the maintainer answers real CVEs with the web UI while Claude times the CLI and then checks every statement. Use when a drill is planned, running or being recorded.
---

# Emergency drill

The acceptance step is `tools/testvm/hetzner/ACCEPTANCE.md` W5; the VM rules are in skill
`testvm`.

## Before

- Everything else of the acceptance run is done; the web UI works in a real browser through the
  tunnel, certificate fingerprint compared.
- On the server: `drill.sh` installed (`. ~/drill.sh`). Its log holds times and commands, never
  output.

## During

- The maintainer sends **"T0 jetzt"** with the CVE. Then `mark T0` and time the CLI in parallel:
  `d provenum where CVE-…`. When the maintainer has written the full answer: `mark T1`.
- The maintainer uses the web UI only. Claude does not help with the answer.

## Check afterwards (before the VMs are destroyed)

1. Every statement on the hosts themselves: `dpkg-query -W`, `uname -r`/`uname -v`,
   `docker image inspect`, the version inside the container, running processes.
2. Fixed versions from independent sources, not from Provenum or the maintainer's notes: the
   Debian Security Tracker page of the CVE, and the upstream advisory (for example php.net
   ChangeLog, tomcat.apache.org security pages). Check given ranges against them.
3. `provenum where` per CVE by CLI, compared with the maintainer's answer.
4. Correct the answer where it differs, and say so.

## Record

Append a "Run YYYY-MM-DD" section to `ACCEPTANCE.md`:
- setup;
- result (met / not met);
- deviations: missing T0, estimated times, checks that could not be done;
- a table of CVEs, answers and times;
- the check against hosts and sources;
- corrections;
- findings.

Every finding becomes an item in `docs/ROADMAP.md`. Findings that can falsely reassure in an
emergency (for example "up to date" or "no action needed" while data is unknown) belong to v0.1.
Only then tell the maintainer that the VMs can be destroyed.
