---
name: testvm
description: Working on the throwaway Hetzner test VMs (tools/testvm/hetzner) for acceptance runs and benchmarks. Use when the maintainer says the VMs are up, or an acceptance step needs real hosts.
---

# Test VMs

The VMs, Terraform and the acceptance steps are described in `tools/testvm/hetzner/README.md`
and `ACCEPTANCE.md`. This skill has the rules for operating on them.

## Who does what

- WSL2 is for development only, without passwordless sudo: commands that need root on WSL
  (`sudo ./bin/provenum collect`) are run by the maintainer.
- The maintainer creates and destroys the VMs (`terraform apply`/`destroy`); Claude's sessions
  have no Hetzner token. Ask for VMs when an acceptance run needs them.
- Claude may operate on the VMs once the maintainer says they are running: user `dev`,
  passwordless sudo, key `~/.ssh/provenum_testvm`.
- `terraform.tfvars` is never read. In README and ACCEPTANCE the line
  `ssh_public_key_path = "~/.ssh/provenum_testvm.pub"` stays required: the test key, never a
  personal one.

## Access

- Addresses: `terraform output -json` in `tools/testvm/hetzner` (reads the local state, no
  token). Never store or commit public IPs, not in notes either; they change with every VM.
- Use a scratch SSH config and known_hosts in the scratchpad (from `terraform output ssh`, with
  `StrictHostKeyChecking accept-new`). Report the server's host key fingerprint to the maintainer
  for comparison with the Hetzner console; never write fingerprints into the repository.
- Targets are reached only through the server (private network 10.42.0.0/16).
- After every (re)creation: `cloud-init status --long` must be `done` without errors on every VM
  (ACCEPTANCE step 0).

## Setup steps that are easy to get wrong

- Build the `.deb` packages from the commit under test and say which commit it is.
- Server certificate: ECDSA P-256 (browsers refuse Ed25519; Chrome offers no P-521). Check the
  browser handshake yourself before handing the URL over (ACCEPTANCE step 1).
- Run the Ansible role from a disposable `debian:12` container on WSL; a second run must report
  `changed=0`.
- Login with the token file `init` writes (`/root/provenum-init-token.txt`: only the token,
  0600); nothing is filtered. As `dev`, which cannot read root's file:
  ```
  sudo install -m 600 -o dev -g dev /root/provenum-init-token.txt ~/token.txt &&
  { provenum login … < ~/token.txt; rc=$?; rm -f -- ~/token.txt; test "$rc" -eq 0; }
  ```
  The copy is removed whether the login succeeds or fails, and the login's exit status is kept.
  `provenum login` refuses empty input. Never show, search or filter the token file or the
  credentials file (no `cat`, `grep`, `awk`, field names or variables).
- cisa.gov refuses the VMs (HTTP 403): bring KEV as an offline bundle (`provenum feeds export`
  on a machine that can sync, `feeds import` on the server). An older EPSS bundle is refused,
  correctly; then sync EPSS directly.
- The systemd-credential master key can only be verified on a VM, not in Docker.
- rsync of the repository to a VM excludes `.git`, `*.tfstate*`, `terraform.tfvars`, `.terraform/`.

## Afterwards

Nothing from the VMs is committed: no outputs with host data, IPs, fingerprints or passwords.
Results go into `ACCEPTANCE.md` (run section) and `docs/benchmarks.md` as numbers and verdicts.
Tell the maintainer when the VMs can be destroyed.
