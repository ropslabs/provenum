# Repository settings

How the GitHub repository is configured, so that changes to it can be followed. These settings
live in GitHub, not in the repository: this page is the record. Change both together.

## Visibility

Public since 2026-12-09. Before that, the full Git history was checked with gitleaks and searched
for IP addresses, home directory paths and tokens; nothing was found that should not be public.

## Security

Enabled on 2026-12-09:

- **Private vulnerability reporting**: the only channel for security reports
  ([SECURITY.md](../SECURITY.md)).
- **Secret scanning** with **push protection**: a push that contains a recognised secret is
  rejected. Provenum's own tokens have fixed prefixes (`pvn_usr_`, `pvn_ai_`, `pvn_ing_`) so that
  scanners can find them.
- **Dependabot alerts** for the Go modules (and the web dependencies once `web/` has them).
  There is no `.github/dependabot.yml`, so no version-update pull requests: dependencies are
  updated by hand, checked with `make vuln` and the CI's govulncheck job.

## Actions

- **Fork pull requests**: workflows of pull requests from forks need approval for all external
  contributors before they run.
- No workflow uses repository secrets or `pull_request_target`; the workflows have
  `permissions: contents: read`, and third-party actions are pinned by commit SHA.
- The CI workflow (`.github/workflows/ci.yml`) runs on pull requests, on pushes to `main`, nightly
  and on demand. The fuzz job and the `test-lifecycle` step run only nightly and on `main`;
  pull requests that change only documentation (`docs/**`, `*.md`) skip the Go jobs; a newer push
  to a pull request cancels its running workflow.
- The live feed check (`.github/workflows/live-feeds.yml`) runs daily and on demand, never on pull
  requests.

## Branch protection on `main`

A branch ruleset on the default branch, active, with no bypass list:

| Rule | Setting |
|---|---|
| Restrict deletions | on |
| Block force pushes | on |
| Require a pull request before merging | on, 0 required approvals; merge method "merge" allowed |
| Require status checks to pass | on, branches must be up to date before merging |
| Require linear history | off (pull requests are merged with merge commits) |
| Require signed commits | off |

Required status checks (source: GitHub Actions), named as the CI jobs are:

- `Changes`
- `Build and test`
- `Integration (collectors, SSH modes, packages, Ansible role in containers)`
- `Lint`
- `govulncheck`
- `Terraform (tools/testvm/hetzner)`
- `Docker image` (since 2026-12-22)

Not required, on purpose:
- `Fuzz (parsers of untrusted input, ADR 0011)`, which does not run on pull requests.
- The live feed check, which depends on external sources.

A job that is skipped counts as passed, so documentation-only pull requests are not blocked.

Why 0 approvals: the project has one maintainer, and GitHub does not let the author of a pull
request approve it. Pull requests are approved by the maintainer before they are merged; the rule
still prevents direct pushes to `main` and merges with failing checks.

If a renamed CI job changes a check name, update the ruleset in the same pull request; otherwise
every pull request waits for a check that never runs.
