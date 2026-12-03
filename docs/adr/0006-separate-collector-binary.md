# ADR 0006: A separate, minimal collector binary

- Status: accepted (supersedes core principle 9 "single static binary" in `CLAUDE.md`)
- Date: 2026-12-03

## Context

Until M1, `provenum` was one binary, and `provenum collect` was the collector that runs, as root,
on every inventoried host. From M2 on, the same binary gains the server: SQLite, SSH and crypto
libraries (`golang.org/x/crypto`), YAML parsing, the HTTP API and later MCP and the web UI. Shipping
all of that to every target host enlarges what runs as root there, what has to be patched there
when a server dependency has a vulnerability, and what is copied over SSH in temporary mode, for
code that is never executed on that host.

## Decision

- Two binaries from one Go module, both static (`CGO_ENABLED=0`), for amd64 and arm64:
  - `cmd/provenum-collect`: the only binary on inventoried hosts. Flags only (standard library
    `flag`, no cobra), no subcommands, no positional arguments. It links only
    `internal/collect`, `internal/model`, `internal/version`, the D-Bus/systemd client and the
    Debian version library. `cmd/provenum-collect/deps_test.go` fails the build on any other
    non-standard-library package; extending its allowlist needs the same justification as a new
    direct dependency.
  - `cmd/provenum`: server and admin CLI (`server`, `init`, `hosts`, `scan`, later `actions`,
    `mcp`, `watch`). `provenum collect` is removed, so there is exactly one collector entry point.
- No build tags: the separation comes from separate `main` packages and is enforced by the test.
- Packaging (nfpm), one package per binary:
  - `provenum-collect`: `/usr/bin/provenum-collect` only. No service, no user, no config.
    The Ansible role `provenum_target` adds the `provenum` user, the pinned key line
    `restrict,command="sudo /usr/bin/provenum-collect"` and the sudoers rule
    `provenum ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""` (no arguments allowed).
  - `provenum`: `/usr/bin/provenum`, the systemd unit, `/etc/provenum/server.yaml` (conffile), and
    `/usr/lib/provenum/collectors/provenum-collect-linux-{amd64,arm64}` with `SHA256SUMS` for the
    SSH temporary mode. The server only copies collectors of exactly its own version and verifies
    the checksum on the target after copying.
- govulncheck runs per binary, so a finding shows whether it ships to targets or only to the server.
- `snapshot.agent.name` is `provenum-collect` (schema v1 had not been released; no consumers).

## Consequences

- Targets run a ~7.5 MB binary without server code; a vulnerability in a server-only dependency
  needs no rollout to the fleet.
- Two packages to build, sign and release; their versions must match for the SSH temporary mode.
  The installed mode tolerates older collectors as long as the snapshot schema version is accepted.
- `make build` produces both binaries, `make collectors` the cross-built collectors.
- The later agent builds on the collector side, not on the server binary; how it is packaged is
  decided in its milestone.
