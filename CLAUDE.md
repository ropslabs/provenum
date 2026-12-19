# CLAUDE.md — Provenum

This file tells Claude Code how to work in this repository. Read it fully before every task,
then read `docs/ARCHITECTURE.md` and `docs/ROADMAP.md`.

## What Provenum is

Provenum is an open-source tool (Apache 2.0) that tells Linux operators **what they need to do
today** to keep their fleet secure and current. It inventories Linux hosts, systemd units and
containers, matches them against vulnerability (CVE), end-of-life (EOL) and version data, and
turns the results into a short, prioritised queue of **actions** — not a wall of CVEs.

Provenum is **agentless by default**: an admin installs the server, points it at existing hosts
via SSH (or imports an Ansible inventory), and sees the first actions within minutes — without
installing a service on production machines. An optional agent exists for networks the server
cannot reach and for remediation.

Target: the best open-source tool in this niche, comfortably handling 100+ servers and
120+ containers on a single small server (internal benchmark target: 1,000 hosts / 5,000
containers — only measured numbers are ever published).

Guiding sentence for every feature decision: Provenum is not the tool that finds the most
vulnerabilities — it is the tool that best tells an operator what to do next.

Question for every change (decided 2026-12-14, ADR 0015): **does it help to know what runs where,
or to act quickly on an important vulnerability?** If not, note it in `docs/ROADMAP.md` for later
instead of building it now.

Provenum is a **clean rebuild** of the earlier project `x3f` (github.com/ropslabs/x3f).
Do not port x3f wholesale. If x3f code is available, individual pieces may be reused after review.

## Core principles (do not violate)

1. **Actions over CVEs.** The primary unit shown to users and AI agents is an *Action*
   ("upgrade openssl on 41 hosts — closes 3 CVEs, 1 actively exploited, 6 services need restart").
   CVEs are evidence underneath an action, never the headline.
2. **Correct before complete.** Use distro-specific advisory data (backport-aware). A false
   positive costs more trust than a missing feature. When unsure, mark a finding as
   `unconfirmed` instead of guessing.
3. **Explainable priority.** Every priority must come with a human-readable "why"
   (e.g. "in CISA KEV", "EPSS 0.92", "package is used by running service nginx.service").
4. **Progressive disclosure.** UI, CLI and MCP all follow the same 4 levels:
   summary → action queue → affected assets → raw evidence.
5. **AI can propose, only humans approve.** An AI agent (via MCP) may read, plan and submit
   plans. It can **never** approve an operation. Approval only happens via the web UI or
   `provenum watch` with a human-authenticated session. Enforce this server-side with token
   scopes — never rely on client behaviour.
6. **The agent is read-only by default.** Remediation is opt-in per host and limited to a fixed
   allowlist of typed actions (e.g. upgrade package X to version Y, pull and recreate compose
   service Z). **No arbitrary shell execution, ever** — not via jobs, not via config, not via MCP.
7. **Agentless by default, agents when needed.** Inventory arrives via SSH pull, snapshot upload
   or agent push — all produce the **same snapshot**; the core never depends on the transport.
   **Changing a host (remediation) requires the agent + executor — never over SSH.**
8. **Unknown is not absent.** If a collector failed or data is stale, never treat missing data
   as "removed" or "fixed". Track coverage per asset and collector, and show gaps explicitly.
9. **Two static binaries, no cgo (`CGO_ENABLED=0`).** `provenum` (server and admin CLI, cobra
   subcommands, web UI embedded with `go:embed`) and `provenum-collect` (the only binary on
   inventoried hosts: collectors, snapshot model and the standard library only — no SQLite,
   SSH/crypto, YAML, cobra or server code; enforced by `cmd/provenum-collect/deps_test.go`).
   See `docs/adr/0006-separate-collector-binary.md`.

## Tech stack

- Go (current stable release), standard layout, `log/slog` for logging, `cobra` for the `provenum`
  CLI (`provenum-collect` uses the standard library `flag` package).
- Storage: SQLite via `modernc.org/sqlite` (pure Go, WAL mode). Keep the store behind an
  interface so Postgres can be added later. Migrations are embedded SQL files.
- Version comparison: `github.com/knqyf263/go-deb-version` (later `go-rpm-version`, `go-apk-version`).
- systemd: D-Bus via `github.com/coreos/go-systemd/v22/dbus`.
- Docker/Podman: Engine API over the unix socket with a minimal HTTP client (only the few
  endpoints we need) — avoid pulling in the full Docker SDK unless clearly necessary.
- MCP: official Go SDK `github.com/modelcontextprotocol/go-sdk`.
- Web UI: React + TypeScript + Vite + Tailwind + shadcn/ui + TanStack Query, in `web/`,
  built into `web/dist` and embedded. SPA only — no Next.js, no SSR. See `docs/adr/0003-frontend-react.md`.
- SSH: `golang.org/x/crypto/ssh` with strict host key verification (no silent trust-on-first-use).
- Agent ↔ server (optional agent mode, later milestone): HTTPS + JSON under `/api/agent/v1/`, mTLS after enrollment.

Before adding any other dependency: check whether the standard library suffices. Justify every
new direct dependency in the PR/commit message.

## Repository layout

```
cmd/provenum/            server and admin CLI — main.go wires the subcommands
cmd/provenum-collect/    collector binary for inventoried hosts (flags only, minimal dependencies)
internal/model/          shared domain types (Asset, Workload, Component, Finding, Action, Operation)
internal/collect/        collectors (shared by all modes via `provenum-collect`): osrelease, dpkg, dpkgfiles,
                         aptsources, kernel, systemd, containers, containerpkgs, procmaps
internal/server/providers/ how snapshots arrive: ssh (pull), upload (push of a snapshot), agent (later)
internal/agent/          optional agent runtime (enroll, schedule, push, job loop) — later milestone
internal/agent/executor/ remediation executor (separate process; verifies jobs itself) — later milestone
internal/server/api/     HTTP handlers (UI API, agent API, MCP-facing API)
internal/server/store/   storage interface + sqlite implementation + migrations
internal/server/feeds/   feed sync: OSV (Debian/Ubuntu), KEV, EPSS, endoflife.date, registries
internal/server/match/   matching engine: components × advisories → findings
internal/server/actions/ grouping findings into actions, priority scoring
internal/server/ops/     operations: plans, approvals, execution state machine
internal/server/events/  event bus + SSE stream
internal/mcp/            MCP server (stdio) talking to the server API
internal/watch/          `provenum watch` terminal client
internal/version/        build info
web/                     frontend
docs/                    ARCHITECTURE.md, ROADMAP.md, adr/
testdata/                real-world fixtures (dpkg status files, os-release, feed samples)
tools/loadgen/           simulated agents for scale tests
```

## Commands

Keep these working at all times (provide a `Makefile`):

```
make build      # builds web (if present), provenum and provenum-collect into ./bin
make collectors # cross-builds provenum-collect (amd64, arm64) + SHA256SUMS into ./bin/collectors
make check      # required before every commit: lint (incl. integration tag), then test; stops at the first failure
make hooks      # enables .githooks/pre-commit, which runs make check
make test       # go test ./... -race, then the web UI's tests; prints a summary, or only the failed tests
make lint       # golangci-lint run
make vuln       # govulncheck per binary, then ./...
make web        # builds the frontend
make run-server # runs a local dev server with ./dev-data (initialised on first run; key outside the data dir)
```

## How to work

- Work **milestone by milestone** as defined in `docs/ROADMAP.md`. Do not start a later
  milestone before the current one meets its acceptance criteria.
- At the start of a task, state which roadmap item you are working on. At the end, tick the
  checkbox in `docs/ROADMAP.md` and summarise what changed.
- Small, focused commits with descriptive messages. Each commit builds and passes tests:
  run `make check` before every commit (the pre-commit hook from `make hooks` enforces it), and
  chain commands only with `&&`, never with `;`, so that a failing step stops everything after it.
- **Tests are mandatory** for collectors, version comparison, matching and action grouping.
  Use real-world fixtures in `testdata/` (e.g. real `/var/lib/dpkg/status` excerpts) and
  table-driven tests. Golden files for matcher output.
- Collectors must be testable without root and without a real system: every collector takes a
  filesystem root (`fs.FS` or a root path) and injectable command/D-Bus interfaces.
- Record significant design decisions as short ADRs in `docs/adr/NNNN-title.md`
  (context, decision, consequences).
- **Verify external data formats before implementing a feed parser.** Feed URLs and schemas in
  `docs/ARCHITECTURE.md` reflect our understanding at time of writing; check the current
  official documentation, save a small sample in `testdata/`, and note the source in the code.
- If a requirement is ambiguous or two principles conflict, stop and ask instead of guessing.

## Safety rules for development

- Never run commands that modify the developer's host system (package installs, service
  restarts, docker prune, etc.) as part of tests or tooling. Integration tests that need a
  real distro run inside disposable containers.
- Never commit secrets, real hostnames, IPs or customer data. Fixtures must be anonymised.
- The agent must never log full file contents or environment variables of containers.

## Code style

- `gofmt`/`goimports`, `golangci-lint` clean. Errors wrapped with context (`fmt.Errorf("...: %w", err)`).
- Context-aware APIs (`context.Context` first param) for anything doing I/O.
- No global mutable state; dependencies passed explicitly.
- Public behaviour documented in `docs/`; user-facing strings in clear, plain English.
