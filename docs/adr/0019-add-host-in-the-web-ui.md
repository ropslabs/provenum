# ADR 0019: "Add host" in the web UI

- Status: accepted (2026-12-22), amended 2026-12-22 (user `provenum-collect` on targets; discarding a host)
- Date: 2026-12-22
- Amends: the web UI session's scopes (docs/server.md, ARCHITECTURE §7); ADR 0004 (how a host is
  prepared for SSH installed mode)

## Context

Until now a host is added with the CLI (`provenum hosts add` or `hosts import --ansible`), and
prepared with the `provenum_target` role or by hand. The quickstart test of 2026-12-22 showed that
a new user with only the web UI gets no further than an empty start page. "Add host" moved into
v0.1 the same day.

Constraints set by the maintainer: Provenum never asks for or stores root credentials of a target;
no trust on first use; no `curl | sh`, the command is visible in full; least privilege; a second
run does no harm; nothing the user types goes into a shell command unchecked; a changed host key
stops with a warning and is never taken over silently.

A web UI session carried `read` and `plan` only: it could not add a host at all.

## Decision

1. **Installed mode, never temporary mode.** The web UI adds hosts in SSH installed mode only,
   with the user `provenum-collect` (amendment below). In SSH temporary mode the SSH user must run any command with sudo
   without a password, so the server's key is root on the host (docs/hosts.md): one leaked key,
   master key or database backup with its master key would be root on every such host. That is
   acceptable for an evaluation from the CLI with a warning, not as the path a web form makes
   easy. In installed mode the same key can run `provenum-collect` without arguments and nothing
   else. The server enforces this, not the UI.
2. **A setup command, shown in full.** The server writes the command (`internal/server/hostsetup`,
   `GET /api/v1/host-setup`). It does on the host what the role does, except installing the
   package, which it requires: it checks sudo, the distribution (Debian, Ubuntu), the package,
   the SSH host keys, an existing user `provenum-collect` with another home, and a home that
   belongs to another user before it changes anything, then creates the user, writes
   the restricted key line and the sudoers rule (checked with `visudo`), and prints the host key
   fingerprints. It downloads nothing, and it holds no host name, address or port: only the
   server's own public key, which must be a plain Ed25519 or ECDSA key without options, quotes
   or line breaks. Nothing typed into the form can reach the shell. A command to undo it is
   shown as well; it never touches the user `provenum` of a Provenum server or its data.
3. **The package first.** The command does not install `provenum-collect`: a download would need
   internet access on the target and a published release, and a server that installs the
   collector itself would be a new mechanism with more attack surface. The UI shows how to
   install the `.deb` before the command (release item in docs/ROADMAP.md).
4. **The operator pastes the fingerprints.** The operator pastes the lines the command printed on
   the host. The server confirms the first key it was offered whose fingerprint is among them,
   and nothing if none matches exactly, or if a line names a key type the host offers with
   another fingerprint (409). Comparing two fingerprints by eye was rejected: people check the
   first and last characters.
5. **A narrow scope for an admin's session.** A web UI session of an admin user carries
   `host-setup` besides `read` and `plan`, never `admin`. `host-setup` allows: reading the setup
   command, adding a host (installed mode, user `provenum-collect`), confirming the key of a host in
   `pending_host_key`, and scanning named hosts. After a key change (`host_key_mismatch`) the
   server refuses a session's confirmation; only `provenum hosts confirm-key` with the admin
   scope confirms a new key. No users, tokens, settings, feeds, archiving, purging, import, key
   scans or ingest tokens. No token can carry `host-setup`. The user's admin flag is read on
   every request.

## Consequences

- An admin can add a host from the browser with one paste on the host and one paste back.
- The CSRF rules of the session (header on every change, `SameSite=Strict`) now protect host
  changes too, so they matter more than before.
- Hosts that are not Debian or Ubuntu, and hosts without the package, cannot be added this way;
  the command says so. Temporary mode and upload hosts stay with the CLI.
- The role and the command must create the same files: the integration tests run both and check
  the result. A change to one needs the same change to the other.
- The command assumes the user's shell is POSIX (bash, zsh, sh), not fish.

## Amendment (2026-12-22): the user on targets is `provenum-collect`

The command, the role and the defaults of `hosts add`, `hosts import` and `POST /api/v1/hosts` used
the user `provenum` on targets. The server's package creates a user of the same name for itself
(home `/var/lib/provenum`, its data), so a server could not inventory its own machine: the command
refused, and the role took the server's user over (new home and shell, the server key able to log
in as it).

- The user on targets is `provenum-collect` (home `/var/lib/provenum-collect`, as before). The
  server's user stays `provenum`. A session's `host-setup` scope adds hosts with
  `provenum-collect` only.
- The command and the role check the same before they change anything, and stop with "Nothing
  changed": a user of that name with another home, or the home owned by another user (an earlier
  setup with `provenum`, which Provenum may still collect from).
- Hosts added before keep their stored user; nothing is moved automatically. `hosts import` keeps
  an existing host's user unless the request names one (`--user`, `--ansible-user`). The way to
  move a host is in docs/hosts.md.
- The command and the role write `authorized_keys` with this server's key alone: a second
  Provenum server set up on the same host replaces the first.

## Amendment (2026-12-22): a session may discard a host nothing was done with

A mistyped address in "Add host" leaves a host that never answers. The UI could not resume it, and
the admin scope (archive, then purge) is not for a web session. So `host-setup` gains one route,
`POST /api/v1/hosts/{name}/discard`, under a rule the server enforces in one transaction
(`store.DiscardHost`), whatever the UI shows:

- the host is active and in SSH installed mode, and a session discards only hosts with the user
  `provenum-collect`, the ones it can add;
- its host key was **never confirmed**: `pending_host_key` with no stored key. A host in
  `host_key_mismatch` had one, so it stays;
- it was **never scanned**: no scan run, no snapshot or inventory, no ingest token. A scan of a
  host with an unconfirmed key is skipped and records no run, so a host whose address was wrong is
  not blocked by the schedule;
- otherwise nothing is removed, the answer is `409` with the reason, and the host is archived and
  purged with the admin scope as before.

The discard is audited (`host.discard`). It leaves no archived record of the host, because nothing
of it existed: no key was trusted and no data was collected. The rule is deliberately narrower
than purge, which needs an archive first and takes any data with it.

## Amendment (2026-12-22): a new admin token from the password, on the server only

With the init token lost or revoked, only the admin password was left, and nothing could create a
token with the `admin` scope: a session never carries it (decision 5). `provenum tokens recover`
closes that gap without weakening decision 5:

- It runs only where the server runs and reads the database directly, like `provenum ssh-key`;
  there is no API route for it. Over the network the password still gives only a session with
  `read`, `plan` and `host-setup`.
- It asks for the admin password on a terminal without echo (never an argument, file or
  environment variable) and checks it against the stored argon2 hash. It creates a token with the
  init token's scopes (`read`, `plan`, `admin`), shown once on the terminal; without a terminal it
  stops before it asks or creates anything.
- The new token (`token.recover`) and every wrong password (`token.recover.denied`) are written to
  the audit log with the actor `local`. Older tokens stay valid; revoking them stays a separate,
  deliberate step (`provenum tokens revoke`).

Whoever can run commands on the server as its user can already read the database and the master
key, so the password check adds no protection against them; it makes the step deliberate and
leaves a trace. A lost password is not covered: it cannot be recovered from its hash, and there is
no command to set a new one yet.
