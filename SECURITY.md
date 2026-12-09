# Security policy

## Status

Provenum is **pre-alpha and not for production use**. There are no releases with security
support yet, and no commitments about response or fix times. Reports are still very welcome:
they are read and handled as well as a small project can.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's **private vulnerability reporting**: on the
repository's **Security** tab, choose **Report a vulnerability**
([direct link](https://github.com/ropslabs/provenum/security/advisories/new)).

This is the only reporting channel. Please do not open a public issue, pull request or
discussion for a vulnerability, and do not report one by email.

A useful report names the affected component and version (or commit), what an attacker can do,
and the steps or a proof of concept to reproduce it. Please do not include real hostnames, IP
addresses or data from systems you do not own.

## Scope

In scope:

- `provenum`: the server, the admin CLI, the HTTP API and the embedded web UI;
- `provenum-collect`: the collector binary that runs on inventoried hosts;
- the Ansible role in `deploy/ansible/` (`provenum_target`);
- the packages built from this repository (`.deb` packages, collector binaries and their
  `SHA256SUMS`).

Examples of what matters most: anything that lets a collector, a snapshot or a feed change a
host or run commands, bypasses token scopes or approvals, leaks credentials or SSH keys, or
weakens SSH host key verification.

Out of scope: vulnerabilities in third-party software that Provenum reports on (report those to
their projects or distributions), and findings that need an already compromised server or admin
account.

## Disclosure

Once a report is confirmed, the fix and a GitHub security advisory are published together, and
the reporter is credited unless they prefer not to be.
