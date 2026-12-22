---
name: pr-workflow
description: Branches, commits, pull requests, CI and merging in Provenum. Use before opening, updating or merging a PR, and when CI fails or hangs.
---

# PR workflow

The hard rules are in `CLAUDE.md` (make check, clean `git status`, merge only with green CI and
the maintainer's approval in the chat). This skill has the steps.

## Branch and commit

1. Branch from an up-to-date `main` (`git checkout main && git pull --ff-only && git checkout -b NAME`).
   Never from another feature branch, unless the PR is deliberately stacked.
2. `make check > "$SCRATCH/check.log" 2>&1 && git add … && git commit …`. The hook runs
   `make check` again; never `--no-verify`.
3. `git status --short` must print nothing, and `git show --stat HEAD` must list every file you
   meant to change. If not, add the rest in a follow-up commit before pushing, and say so.
4. Justify every new direct dependency in the commit message. Scope changes need an ADR or an
   ADR refinement.

## Pull request

- Push, then `gh pr create --base main`. The PR description holds the details (what, why, how
  tested, follow-ups); the report in the chat stays short.
- Follow-ups go into `docs/ROADMAP.md` in the same PR, so they survive the session.
- Required checks: Changes, Build and test, Integration, Lint, govulncheck, Terraform, Docker image. Docs-only
  PRs skip some; the merge state must still be `CLEAN`.
- Merge state `BEHIND`: `gh pr update-branch N`, then wait for CI again.
- A hanging check (seen with Terraform): rerun the job (`gh run rerun RUN --job JOB`), or as a last
  resort push an empty commit to rerun everything. Never merge past branch protection.

## Known flaky tests

Rerun the test alone, then `make check` again. Report the flake; never retry silently in a loop.

- `TestSchedule` (`internal/server/scan`): probably fixed by #136, to be observed:
  `go test -race ./internal/server/scan -run TestSchedule -count=5`. If it fails again, report it
  under the ROADMAP v0.1 item "Flaky tests" with the failure text.

`TestScanJournalAndInventory` and `TestFeedsListAndSync` had a cause found and fixed (the WSL wall
clock steps backwards; #135 and the ingest order of ADR 0007, amendment of 2026-12-21). A
failure of either is a new bug, not a flake.

## Merge (only after the maintainer approved this PR in the chat)

GitHub in this repo **closes** a PR whose base branch is deleted; it does not retarget it. So,
before every merge, with no exceptions:

1. `gh pr list --state open --base BRANCH --json number --jq '.[].number'`
2. For each number: `gh pr edit N --base main`.
3. Run step 1 again. Only if it prints nothing: `gh pr merge M --merge --delete-branch`.
   Otherwise merge without `--delete-branch` and delete the branch later.

Then `git checkout main && git pull --ff-only`. The maintainer starts a new session after each
finished PR.
