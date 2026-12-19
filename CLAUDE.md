# CLAUDE.md — Provenum

This file tells Claude Code how to work in this repository. Read it fully before every task.
Then always read, and nothing more by default:
- the section of the current milestone in `docs/ROADMAP.md`, and its "Explicitly not planned";
- the titles of the ADRs (`ls docs/adr`).

Before a design decision, search `docs/ARCHITECTURE.md` and `docs/adr/` for the terms it
touches and read the hits. Processes have skills in `.claude/skills/`: `pr-workflow` (branches,
PRs, CI, merging), `testvm` (Hetzner test VMs) and `drill` (emergency drill and its record).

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
Do not port x3f wholesale. x3f may be cloned read-only; reuse individual pieces only after review and after asking.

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

`cmd/provenum` (server and admin CLI), `cmd/provenum-collect` (collector binary), `internal/model`
(domain types), `internal/collect` (collectors), `internal/server/...` (providers, api, store,
feeds, match, actions, where, ops, events), `internal/mcp`, `internal/watch`, `web/` (frontend),
`docs/` (ARCHITECTURE, ROADMAP, adr), `testdata/` (anonymised real-world fixtures), `tools/`
(demo, loadgen, testvm, testreport). Optional agent and executor: `internal/agent/` (later).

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
- One branch and one PR per change; never push to `main`. Small, focused commits with
  descriptive messages. Each commit builds and passes tests: run `make check` before every
  commit (the pre-commit hook enforces it; never `--no-verify`), redirected to a file
  (`make check > log 2>&1`). Chain commands only with `&&`, never with `;`, so that a failing
  step stops everything after it.
- **After every commit, `git status` must be clean.** Otherwise the commit is incomplete: check
  `git show --stat HEAD` and add what is missing.
- Merge only when CI is green **and** the maintainer approved that PR in the chat
  (`gh pr merge N --merge --delete-branch`). Details, including stacked PRs: skill `pr-workflow`.
- Improvements that do not block the next visible step go into `docs/ROADMAP.md` instead of
  being built now. Ask only about decisions that change the direction.
- **After every finished PR the maintainer restarts the session with `/clear`**: everything the next task needs belongs in the ROADMAP, an ADR or the PR, never only in the chat.
- **Report format** to the maintainer (in German): changed / to decide / CI status. Details are in the PR description, not repeated in the chat.
- Everything in the repository is in English.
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
- Never commit secrets, real hostnames, IPs or customer data. Fixtures must be anonymised;
  show recorded host data (Docker API, D-Bus, dpkg) to the maintainer before committing it.
- The agent must never log full file contents or environment variables of containers.
- **Secrets** (passwords, tokens, keys) never appear in any output, not even partially or
  masked. Do not read, show, search or filter credential files, not even their field names;
  pass values into commands via a file, stdin or an environment variable.
  **Only exception:** a secret may be piped straight into the command that needs it, with
  `set -o pipefail`, with no output on the terminal and without storing it anywhere in between
  (example in skill `testvm`).
- **No data from test VMs** in the repository, skills or notes: no public IPs, host key or
  certificate fingerprints, passwords, apt source URIs or personal data. Test names (VM names,
  the private 10.42.x addresses of `tools/testvm`) are fine. Never read `terraform.tfvars`.
- Never commit `terraform.tfvars`, Terraform state or `.terraform/`. Never delete git-ignored
  files (`terraform.tfvars`, `*.tfstate`, `dev-data/`, `demo-data/`).
- `terraform apply` and `destroy` are done by the maintainer only.
- Quote shell variables and check them for empty before destructive commands (`rm`,
  `docker rm`, `find -delete`); use fixed paths in removal rules. Stop only processes you
  started, by verified PID or task ID (never `pkill -f`).
- Pipes only with `set -o pipefail` when the exit status matters (never `make check | tail`).
- Never bypass a lock or check: no merging past branch protection (rerun a hanging check
  instead), no working around a refused command; say what was refused.
- `--delete-branch` only when no open PR builds on the branch (check in skill `pr-workflow`).
- No contact with outside parties: Claude drafts mails or posts in English, the maintainer
  sends them. Never send the maintainer's name, e-mail or other personal data to outside
  services.

## Code style

- `gofmt`/`goimports`, `golangci-lint` clean. Errors wrapped with context (`fmt.Errorf("...: %w", err)`).
- Context-aware APIs (`context.Context` first param) for anything doing I/O.
- No global mutable state; dependencies passed explicitly.
- Public behaviour documented in `docs/`; user-facing strings in clear, plain English.
- British spelling (the misspell linter enforces it). No Prettier; keep the existing format.
