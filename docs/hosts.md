# Hosts

Provenum collects from hosts over SSH (agentless). Each host is a record on the server with an
address, port, SSH user, collection mode, labels and its **SSH host key**. Commands that change
hosts need a token with the `admin` scope; `read` can list them. See [server.md](server.md#cli)
for `provenum login`.

## Host keys: no trust on first use

The server never trusts a host key it has not been told to trust. When a host is added, the
server fetches the keys it offers (one per type: Ed25519, ECDSA, RSA with SHA-2; never `ssh-rsa`
with SHA-1); the handshake stops there, nothing is authenticated. The host is
`pending_host_key` and is **not scanned** until one key is confirmed, in one of three ways:

| How | Command |
|---|---|
| Fingerprint you checked on the host itself | `provenum hosts add web-01 --fingerprint SHA256:…` or `provenum hosts confirm-key web-01 --fingerprint SHA256:…` |
| A known_hosts file you already trust | `--known-hosts ~/.ssh/known_hosts` (on `add`, `import` and `confirm-key`) |
| Interactively, on a terminal | `provenum hosts add web-01` or `provenum hosts confirm-key web-01` asks `Trust SHA256:… (ssh-ed25519)? [y/N]` |

Get the fingerprint on the host itself (console, or a session you already trust), not over a new
connection: `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`.

known_hosts files are read by the CLI with OpenSSH's rules: hashed names, patterns, `@revoked`,
and ports. An entry without a port applies to port 22 only; a host on another port needs
`[address]:port` (as OpenSSH writes it). The CLI looks the host up by address and by name. A
host that known_hosts lists **with other keys** is never confirmed; the CLI warns (a key change,
or another machine at that address).

Once confirmed, the server accepts exactly that key and asks only for its type. If a host
presents another key later, it becomes `host_key_mismatch` and is not contacted again until a
new key is confirmed with `confirm-key`; the confirmation is written to the audit log with the
previous fingerprint.

## Commands

```sh
provenum hosts add web-01 --address 192.0.2.10 --label web --known-hosts ~/.ssh/known_hosts
provenum hosts list
provenum hosts show web-01            # JSON with the confirmed and offered keys
provenum hosts confirm-key web-01     # fetch the keys again and confirm one
provenum hosts remove web-01          # archive: no more scans or uploads, journal kept
provenum hosts list --archived
provenum hosts restore web-01         # collect it again
provenum hosts purge web-01           # delete an archived host for good, journal included
```

**Removing is archiving.** `hosts remove` stops all collection from the host: it is no longer
scanned, its ingest tokens are revoked and it leaves `hosts list`. Its inventory, journal and last
snapshot stay as evidence ("when was openssl patched on web-01?"), and `provenum journal --host
web-01` still shows them. An Ansible import leaves an archived host as it is (result `archived`);
`hosts restore` makes it active again (an upload host then needs a new `ingest-token`). Only
`hosts purge` deletes an archived host with everything it has: inventory, journal, scan history
and snapshot. It cannot be undone; on a terminal you type the host's name to confirm, elsewhere
`--yes` is required. The audit log records the purge with what was deleted. A new host cannot take
the name of an archived one until that is purged.

`add` options: `--address` (default: the name), `--port` (22), `--user` (`provenum`), `--mode`
(`ssh-installed`, or `ssh-temporary` for evaluation), `--label` (repeatable). With
`--fingerprint`, the host is stored only if it offers that key; if it cannot be reached, nothing
is stored. Without it, an unreachable host is stored as `pending_host_key` with the reason.

## Import from Ansible

```sh
provenum hosts import --ansible inventory.yml --known-hosts ~/.ssh/known_hosts
```

Reads a static inventory, INI or YAML (`.yml`, `.yaml`):

- hosts, including ranges such as `web[01:20].example.com`, `www[01:50:2]` and `db-[a:f]`;
- `ansible_host` and `ansible_port` (also the legacy `ansible_ssh_host`/`ansible_ssh_port` and
  `host:port` in INI), with Ansible's precedence: `all` < parent group < child group < host;
- groups, including parents via `:children`; they become labels (`all` and `ungrouped` do not).

The SSH user is `--user` (default `provenum`, the user the `provenum_target` role creates).
`ansible_user` is usually an admin account and is used only with `--ansible-user`; the CLI then
warns and names the accounts. Once such an account lists the server's key in `authorized_keys`,
the server key can do everything that account can, not only collect. With `--mode
ssh-temporary` that means root (see below).

Existing hosts (same name) are updated; their confirmed keys are kept. If a host moved to a
machine with another key, it shows up as `host_key_mismatch` on its next connection. After the
import, the CLI asks the server to fetch the keys of every host without a confirmed key (8 at a
time) and confirms those the known_hosts files list. The summary names the pending and
unreachable hosts.

Not supported, and reported as errors instead of guessed: dynamic inventories (export them with
`ansible-inventory -i inventory.py --list -y > inventory.yml`), templated values (`{{ … }}`),
vault-encrypted values, and groups that are used but never defined.

## Collection modes

| Mode | On the host | Use |
|---|---|---|
| `ssh-installed` (default) | Package `provenum-collect`, user `provenum-collect` with the key line `restrict,command="sudo /usr/bin/provenum-collect"` and the sudoers rule `provenum-collect ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""` (the `provenum_target` role or the [setup command](#setup-command) sets this up) | Production: the server key yields inventory only, no shell, no arguments |
| `ssh-temporary` | Only an SSH user that may run **any** command with sudo without a password | Evaluation only: nothing installed, but **the server key is root on the host** |
| `upload` | Package `provenum-collect`, an ingest token and a timer that uploads ([below](#upload-hosts)) | Hosts the server cannot reach; the server never connects |

> **Warning: in SSH temporary mode the server's SSH key has full root access to the host.**
> The SSH user must be allowed to run any command with `sudo` without a password, because the
> collector is copied to a new path on every run. Anyone who obtains the server's SSH key
> (or the master key that encrypts it, or a database backup together with that master key) can
> log in as that user and become root on every host in this mode. There is no forced command and
> no sudoers rule limiting it. Use this mode only to evaluate Provenum on a few hosts, and move to
> `ssh-installed` before production. There the same key can only run `provenum-collect` with no
> arguments.

In **SSH temporary mode** the server asks `uname -m`, picks its own collector for that
architecture (amd64 or arm64, shipped in `collectors_dir` with `SHA256SUMS`), and in one shell
session: creates a private directory with `umask 077` and `mktemp -d`
under the user's home (`ssh_temp_dir` to choose another place; `/tmp` is often mounted
`noexec`), copies the binary, checks its SHA-256 **on the host**, runs it with `sudo -n`, and
removes the directory on every exit, also when the connection drops. Other architectures, a
failed checksum, a `noexec` directory and a sudo password prompt are reported with the reason.

The collectors are verified against `SHA256SUMS` on the server before every scan in this mode,
again whenever `SHA256SUMS` or a collector changed on disk (unchanged files are not hashed again).
Replacing them, by a package upgrade or `make collectors`, therefore needs no server restart. A
collector that does not match `SHA256SUMS` is refused and nothing is sent; one replaced between
the check and the copy is not sent either, and the next scan uses the new one.

## Setup command

The server writes the command that prepares a host for SSH installed mode
([ADR 0019](adr/0019-add-host-in-the-web-ui.md)): `GET /api/v1/host-setup` returns it with the
server's public key as `command`, the command that undoes it as `removal_command`, and how the CLI
is started on the server as `cli_command` ([server.md](server.md#configuration)). The command does on
the host what the `provenum_target` role does, except installing the package: install
`provenum-collect` first ([install.md](install.md)). Run it on the host in bash, zsh or sh, as root
or as a user with sudo. Here it is with a placeholder for the key (`provenum ssh-key` prints it):

```sh
if command -v sudo >/dev/null 2>&1; then sudo sh -eu <<'EOF'
grep -Eqs '^ID="?(debian|ubuntu)"?$' /etc/os-release || { echo 'provenum: only Debian and Ubuntu are supported. Nothing changed.' >&2; exit 1; }
test -x /usr/bin/provenum-collect || { echo 'provenum: install the provenum-collect package first. Nothing changed.' >&2; exit 1; }
ls /etc/ssh/ssh_host_*_key.pub >/dev/null 2>&1 || { echo 'provenum: no SSH host keys in /etc/ssh (is openssh-server installed?). Nothing changed.' >&2; exit 1; }
home=$(getent passwd provenum-collect | cut -d: -f6)
if [ -n "$home" ] && [ "$home" != /var/lib/provenum-collect ]; then
  echo "provenum: a user provenum-collect with home $home exists. Nothing changed." >&2; exit 1
fi
owner=$(stat -c %U /var/lib/provenum-collect 2>/dev/null || true)
if [ -n "$owner" ] && [ "$owner" != provenum-collect ]; then
  echo "provenum: /var/lib/provenum-collect belongs to the user $owner (an earlier setup with another user?). Nothing changed." >&2; exit 1
fi
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
printf '%s\n' 'restrict,command="sudo /usr/bin/provenum-collect" <public key of the server>' > "$t/authorized_keys"
printf '%s\n' 'provenum-collect ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""' > "$t/sudoers"
visudo -cqf "$t/sudoers"
[ -n "$home" ] || useradd --system --user-group --home-dir /var/lib/provenum-collect --create-home --shell /bin/sh --password '*' provenum-collect
install -d -m 700 -o provenum-collect -g provenum-collect /var/lib/provenum-collect/.ssh
install -m 600 -o provenum-collect -g provenum-collect "$t/authorized_keys" /var/lib/provenum-collect/.ssh/authorized_keys
install -m 440 -o root -g root "$t/sudoers" /etc/sudoers.d/provenum-collect
echo 'provenum: done. Paste these lines into Provenum to confirm the host key:'
for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$k"; done
EOF
else echo 'provenum: sudo is not installed. Provenum runs the collector with sudo: install it as root (apt-get install sudo), then run this again. Nothing changed.' >&2; false; fi
```

The heredoc is quoted (`<<'EOF'`), so the shell you paste into expands nothing in it. The command:

1. stops if `sudo` is missing: the forced command runs the collector with sudo, also when you are
   root;
2. checks, before it changes anything: Debian or Ubuntu (`ID` in `/etc/os-release`),
   `/usr/bin/provenum-collect`, SSH host keys in `/etc/ssh`, a user `provenum-collect` with another
   home than `/var/lib/provenum-collect`, and a `/var/lib/provenum-collect` that belongs to another
   user (a host set up before 2026-12-22 with the user `provenum`, [below](#hosts-set-up-with-the-user-provenum));
3. checks the sudoers rule with `visudo`, creates the system user `provenum-collect` (no password,
   key login only), and writes `authorized_keys` and `/etc/sudoers.d/provenum-collect` as the role
   does;
4. prints the host key fingerprints (`ssh-keygen -lf`).

A second run writes the same files and changes nothing. The command holds no host name, address or
port, only the server's key, which the server checks first (a plain Ed25519 or ECDSA key: no
options, quotes or line breaks).

**It replaces `authorized_keys`.** The file of the user `provenum-collect` then holds this server's
key alone, as the role writes it. A second Provenum server whose command or role runs on the same
host replaces the first one's key: the first server can no longer log in and reports the host as
refusing the login. One host is collected by one Provenum server.

**A Provenum server may inventory its own machine.** The server's package creates the user
`provenum` with home `/var/lib/provenum` (its data); the command and the role use the user
`provenum-collect` and never change `provenum`. The integration tests set both up on one host, scan
it, and remove the setup again while the server keeps running.

**Confirming the key with the printed lines.** `POST /api/v1/hosts/{name}/host-key` takes
`{"text": "<the lines>"}` instead of `{"fingerprint": …}`. The server confirms the first key the
host offers, in the server's order of preference, whose fingerprint is among the lines. It
confirms **nothing** when no fingerprint matches an offered key exactly, or when a line names a key
type the host offers with another fingerprint (`409`: another machine at that address, or someone
in between). Lines of types the server does not use (DSA) are ignored.

**Web UI sessions.** The session of an admin user carries the scope `host-setup`
([server.md](server.md#authentication)), which allows exactly: `GET /api/v1/host-setup`;
`POST /api/v1/hosts` in SSH installed mode with the user `provenum-collect`;
`POST /api/v1/hosts/{name}/host-key` for a host in `pending_host_key`; `POST /api/v1/scans`
for named hosts; and `POST /api/v1/hosts/{name}/discard` ([below](#discarding-a-host-added-by-mistake)). After a key change (`host_key_mismatch`) the server refuses the session's
confirmation with `403`: check the host itself, then confirm a new key with `provenum hosts
confirm-key` (scope `admin`). Everything else needs `admin`.

### "Add host" in the web UI

The page `/hosts/new` (the "Add host" button of the Assets view; on a server without hosts, the
start page) takes an admin's session through the same steps, one card each:

1. **Form:** name, address, port. Mistakes are named before anything is sent; the server checks
   again. The host is stored at once in `pending_host_key`, also when it cannot be reached (its
   `key_error` says why), so that a reload can resume it.
2. **Install the package** (until the release has download links, two blocks with a copy button
   each: on the workstation build with `make debs`, check the sum, copy with `scp`, with `-P` when
   the host's SSH port is not 22; on the host `apt install`), and **run the setup command** exactly as the server sends it
   ([above](#setup-command)). Both are shown again whenever the page is reopened for a host whose
   key is not confirmed: `/hosts/new?host=NAME`, also from "Setup not finished · continue" in the
   host list and on the start page.
3. **Paste the printed lines** to confirm the host key. Each failure says its cause and the next
   step: not reachable (`502`), none of the fingerprints matches (`409`), another machine at the
   address (`409`), nothing that looks like a fingerprint (`400`). A host whose key changed shows a
   red warning and no confirm button; only `provenum hosts confirm-key NAME` takes a new key. The
   page shows that command to copy as this server starts the CLI (`cli_command`; with Docker
   `docker compose exec provenum provenum hosts confirm-key NAME`, [docker.md](docker.md#the-cli)).
   Host names and addresses that would carry shell characters into such a line are refused when a
   host is added, on every way (web UI, API, import): a name is letters, digits, `.`, `_` and `-`,
   starting with a letter or digit, at most 253 characters.
4. **First scan,** started by the confirmation. A failed scan shows its cause (not reachable, the
   key refused for the user, with a hint about `AllowUsers` in `sshd_config`, sudo rule or package
   missing, timeout) and "Scan again", without starting over; the package and the command can be
   shown again from there. Without data from the feeds the result reads **unknown**, never "up to
   date", and says why: still loading (only while a feed without data is syncing), failing
   (with the error), the server is set to offline, or the state could not be read. The result
   counts only what was asked: installed packages where dpkg was read (with "Where does openssl
   run?", or another installed package without openssl); containers where the Docker and Podman
   collectors ran ("not installed" only with no socket *and* no package of the runtime); services
   where systemd was asked ("no systemd" when it is not the init system). Otherwise "unknown"
   with the collector's reason, never 0.

"Remove this host" on the host page gives the removal steps ([below](#removing-a-host)). A session
without `host-setup` sees none of this. Browser tests against a real server and a container:
`web/e2e` (`make integration`).

### Discarding a host added by mistake

A mistyped address leaves a host that never answers. `POST /api/v1/hosts/{name}/discard` (the web
UI's "Discard this host") deletes it, with the scopes `host-setup` or `admin`, and only if nothing
was ever done with it: the host is active, in SSH installed mode, its host key was **never
confirmed** (not even once: a host in `host_key_mismatch` had one), it has **no scan run**, no
snapshot or inventory and no token. The server checks this in the same transaction as the delete
and answers `409` with the reason otherwise; the UI's button is only a convenience. A session also
discards only hosts with the user `provenum-collect`, the ones it can add. The discard is audited
(`host.discard`). Every other host is archived and purged ([below](#removing-a-host)).

### Removing a host

In Provenum first, so that it stops connecting: `provenum hosts remove NAME` (archive), and
`provenum hosts purge NAME` to delete its data. Then on the host:

```sh
sudo sh -eu <<'EOF'
rm -f /etc/sudoers.d/provenum-collect
if [ "$(getent passwd provenum-collect | cut -d: -f6)" = /var/lib/provenum-collect ]; then
  userdel provenum-collect
  rm -rf /var/lib/provenum-collect
  echo 'provenum: removed the user provenum-collect with its key, and the sudoers rule.'
else
  echo 'provenum: removed the sudoers rule, if any. No user provenum-collect here: nothing else changed.'
fi
EOF
```

It removes the sudoers rule, and the user `provenum-collect` with its home and key only when the
home is `/var/lib/provenum-collect`. It never touches the user `provenum`: on a Provenum server that
is the server's, with its data. The package stays; remove it with `sudo apt purge provenum-collect`.

### Hosts set up with the user provenum

Until 2026-12-22 the role, the setup command and the default of `hosts add` and `hosts import` used
the user `provenum` on targets. That collided with the Provenum server's own user when a server
inventoried its own machine. Hosts added before keep their stored user, and Provenum keeps
collecting from them as before: nothing is moved automatically. `hosts import` keeps the stored
user of an existing host unless `--user` or `--ansible-user` is given.

- To run the role on such a host again, set `provenum_target_user: provenum`. With the default
  user the role, like the setup command, stops and changes nothing, because
  `/var/lib/provenum-collect` belongs to `provenum`.
- To move such a host to `provenum-collect`: run the removal command above (it removes the sudoers
  rule), then `sudo userdel -r provenum` only if `getent passwd provenum` shows the home
  `/var/lib/provenum-collect` (never on a Provenum server), then the setup command or the role, and
  change the stored user with `provenum hosts import --ansible FILE --user provenum-collect` and an
  inventory that lists the host (there is no other command that changes a host's user).

## Scans

```sh
provenum scan                 # all hosts
provenum scan web-01 db-01    # some hosts; --no-wait returns at once
```

The server connects with its SSH key (from `provenum init`), accepts only the confirmed host key
and asks only for its type, and runs `sudo /usr/bin/provenum-collect` (in SSH installed mode the
forced command in `authorized_keys` runs that anyway, so no arguments ever reach the collector).
Hosts without a confirmed key are **skipped** with the reason; a host that presents another key
fails, becomes `host_key_mismatch` (audit log entry with both fingerprints) and is not contacted
again until a new key is confirmed. `provenum scan` exits with an error if any host failed.

Common failures are explained: the server's key not in `authorized_keys`, sudo asking for a
password (sudoers rule missing), `provenum-collect` not installed. Limits per host: 15 s to
connect, 5 min for the whole run, 64 MiB of snapshot.

The server also scans every host with a confirmed key once per `scan_interval` (default 15 min,
`0` turns it off), at most `scan_workers` (default 32) at a time. Each host has a fixed offset
within the interval derived from its ID, so the load is spread evenly. A host is never scanned
twice at the same time.

Every snapshot is ingested right after the scan (see [Inventory, journal and
coverage](#inventory-journal-and-coverage)). The latest raw snapshot of each host is stored
(compressed) and kept for as long as the host exists. A failed scan keeps the previous snapshot, and ingest does not consume it, so findings
can be recomputed from it later (for example after a matcher fix) without contacting the host.
Scan runs (time, trigger, status, error, duration) are kept for `scan_history` (default 7 days).
Each host's latest run is always kept. `provenum hosts list` shows the last scan, and
`GET /api/v1/hosts/{name}/snapshot` returns the latest snapshot.

## Upload hosts

For a host the server cannot reach, or when you already run jobs on your hosts, the host sends
its own snapshots. The server never connects to an upload host and never runs anything on it.

```sh
provenum hosts add db-01 --mode upload
provenum hosts ingest-token db-01 --as-header --output db-01.header
```

The ingest token (`pvn_ing_…`) can do exactly one thing: upload snapshots **for this host**. It
cannot read anything and cannot upload for another host. `ingest-token` again creates a new token
and revokes the old one. Removing the host revokes its token. Copy the file to the host as
`/etc/provenum/ingest.header` (`root:root`, `0600`), then delete your copy. With `--as-header`
the file holds `Authorization: Bearer …`, which `curl -H @FILE` reads. Do not put the token on
the curl command line: process arguments are visible to every local user.

On the host, with the `provenum-collect` package installed, run as root:

```sh
provenum-collect | gzip | curl --fail-with-body --silent --show-error --max-time 120 --retry 5 \
  -H @/etc/provenum/ingest.header -H 'Content-Type: application/json' -H 'Content-Encoding: gzip' \
  --data-binary @- https://provenum.example.org/api/v1/snapshots
```

For example, as a systemd timer:

```ini
# /etc/systemd/system/provenum-upload.service
[Unit]
Description=Send a Provenum snapshot
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'set -o pipefail; /usr/bin/provenum-collect | gzip | curl --fail-with-body --silent --show-error --max-time 120 --retry 5 -H @/etc/provenum/ingest.header -H "Content-Type: application/json" -H "Content-Encoding: gzip" --data-binary @- https://provenum.example.org/api/v1/snapshots'

# /etc/systemd/system/provenum-upload.timer
[Timer]
OnCalendar=*:0/15
RandomizedDelaySec=15min
FixedRandomDelay=true

[Install]
WantedBy=timers.target
```

**Spread the uploads over the interval.** `RandomizedDelaySec=` as long as the interval, with
`FixedRandomDelay=true`, gives every host its own fixed time within each quarter of an hour
(derived from its machine ID), so a fleet uploads evenly instead of all at once. The server
ingests a few uploads at a time; hosts that all upload at the same moment are partly refused with
`503` and retry (`--retry 5`), which delays their data ([server.md](server.md#configuration)). A
host that comes back after a refusal goes before uploads arriving for the first time.

The server accepts up to 64 MiB of snapshot (uncompressed, the same limit as over SSH), plain or
with `Content-Encoding: gzip`. It answers with what changed, including `clock_skew_seconds` and,
if the host's clock is off, a warning. The same snapshot sent again (a retry) is answered with
`"duplicate": true` and changes nothing. A busy server answers `503` with `Retry-After` and has
stored nothing; `--retry 5` makes curl send the snapshot again after the time the server asks for
([server.md](server.md#configuration)), and the server lets such a return go before first
attempts. Each refusal says `not stored, retry after N seconds`. If every attempt is refused,
curl exits with code 22 (`The requested URL returned error: 503`), the unit fails, and the server
logs the warning `upload refused: no ingest slot` with the host's name; that snapshot is not
stored. The current state comes with the next upload: every snapshot is complete, the package
upgrade history from the dpkg logs included. States that existed only between two stored uploads
are missing from the change journal (a container that only ran then, a package installed and
removed again), and a change since the last stored upload is dated to the next one. An invalid snapshot (`400`) counts as a failed run in the
host's coverage. Every upload is a run in `provenum hosts list` (trigger `upload`). A host that stops
sending turns stale after `asset_stale_after`. Use HTTPS (see [server.md](server.md)): the token
travels with every upload.

`hosts import --mode upload` creates upload hosts from an inventory, without tokens. Create one
per host with `ingest-token`, for example in the play that installs the timer. A host cannot
switch between SSH and upload collection; remove and purge it, then add it again.

## Inventory, journal and coverage

Each snapshot updates the host's inventory: OS, kernel, packages, systemd units, containers and
the packages inside running containers ([ADR 0007](adr/0007-ingest.md)). **Only sections whose
collector succeeded change anything.** If a collector failed, was skipped or is unsupported, its
previous data stays as it was and nothing is recorded as removed. For example, when Docker is
stopped, the host's containers stay listed and no removals are journaled; the coverage shows
`containers.docker` failing.

```sh
provenum hosts list                      # COVERAGE: ok, "1 failed", "2 stale", "host stale", "clock 2h behind"
provenum hosts show web-01               # JSON: asset (OS, kernel, last seen), coverage per collector, gaps with details
provenum hosts packages web-01           # packages; --container NAME for a container's packages
provenum hosts workloads web-01          # systemd units and containers
provenum journal --since 24h             # what changed; --host, --name openssl:amd64, --limit, --json
```

**Journal.** Packages added, removed or changed (old → new version), units and containers added
or removed, OS and running kernel changed. The first successful scan of a host records one
**baseline** entry per section ("1532 packages"), not one entry per package: nothing was seen
being installed. A new container is one entry (with its image), and its packages are its
baseline. A container recreated by Compose gets a new ID, so it shows as removed and added. Unit
state changes (active → failed) are current state, not journal entries. Entries carry the time
the server received the snapshot. They are kept for `journal_retention` (400 days), also while
the host is archived; only `hosts purge` removes them earlier.

**Coverage.** For each collector the server keeps the last status, error, last success and the
number of failed runs in a row. A collector is **stale** after `stale_after_runs` (3) failed runs.
A host is **stale** when it has not been collected for `asset_stale_after` (24 h). If a host
cannot be collected at all (unreachable, authentication, timeout), every collector counts a failed
run with the reason, and its data stays. `unsupported` and `skipped` are definite answers (for
example Podman not installed), not failures.

**Identity.** The machine ID a host reports is shown, and hosts that share one (cloned VMs, golden
images) are listed in `shares_machine_id_with`. They are never merged.

**Time.** Snapshots are ordered by when the server received them, never by the host's clock or
the server's: a host whose clock jumped back keeps being collected and does not go stale, and so
does every host after the server's clock stepped back. The host's clock is
only checked for plausibility. `collected_at` minus the receipt time is kept as
`clock_skew_seconds` (in `hosts show`). Beyond `clock_skew_tolerance` (5 minutes) the coverage
shows it (`clock 2h behind` in `hosts list`, `clock_skew_seconds` in the coverage summary), and the
server logs a warning. A snapshot identical to the last one ingested (same sha256) is a duplicate:
nothing is written, and the host does not count as seen again.
