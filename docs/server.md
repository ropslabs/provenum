# `provenum server` and `provenum init`

`provenum` is the server and admin CLI. It never runs on inventoried hosts; they run
[`provenum-collect`](collect.md) ([ADR 0006](adr/0006-separate-collector-binary.md)).

## First start

Install the `provenum` package first ([install.md](install.md)). It brings the systemd unit and
the `provenum` user.

```sh
sudo provenum init --service-user provenum   # once
sudo systemctl daemon-reload                  # if init wrote a unit drop-in
sudo systemctl start provenum
```

With Docker Compose, see [docker.md](docker.md).

For a development setup without root:

```sh
make run-server          # init on first run (database in ./dev-data/data, key in ./dev-data), then serve on 127.0.0.1:8080
```

`provenum init`:

1. creates the data directory with mode `0700` and the SQLite database (`provenum.db`, `0600`).
   An existing empty directory that group or others can access (a mount point created with
   `0755`) is changed to `0700`; one that already holds something is refused. A directory it
   cannot write to is refused with that reason. The same holds for the master key's directory
   when `init` does not run as root;
2. creates the **master key** (32 random bytes, see below);
3. creates the admin user with an argon2id password hash: typed in without echo
   (`--ask-password`), read from `--admin-password-file` (at least 12 characters each), or
   generated (24 random characters);
4. creates a **bootstrap API token** with the scopes `read`, `plan` and `admin`, not `approve`;
5. creates the server's **SSH key** (Ed25519), sealed with the master key;
6. writes the generated admin password and the token to a **new file with mode `0600`**
   (`--credentials-file`, default `~/provenum-init-credentials.txt`, never inside the data
   directory) and prints its path. The token alone also goes into its own new `0600` file
   (`--token-file`, default `provenum-init-token.txt` next to the credentials file), so that
   `provenum login --server URL < FILE` needs no filtering. A password you chose is not written. The secrets themselves
   are printed only when standard output is a terminal, so they never end up in a pipe, a log
   or a CI transcript. Move them into a password manager and delete the file. The database
   stores only hashes and sealed values.

It also prints the `authorized_keys` line for SSH installed mode (a public key, not a secret);
`provenum ssh-key` shows it again at any time (`--authorized-keys`: only the line). It reads the
database directly, so it runs on the server, also while the server runs.

`--terminal-only` (default from `PROVENUM_INIT_TERMINAL_ONLY`, which the Docker image sets) writes
no credentials or token file: the generated password and the token are shown once on the terminal
and stored nowhere in clear. `init` then refuses to run when standard output is not a terminal,
before it creates anything.

All database changes happen in one transaction. `init` refuses to run on an initialised data
directory and changes nothing then; it also refuses an existing credentials file. When run as
root it needs `--service-user` (normally `provenum`); the data directory is handed to that user,
the master key and the credentials file stay root's.

### Master key

The master key seals secrets in the database (today the SSH private key, later registry
credentials). It is never stored in the database. `--master-key` chooses where it goes;
`auto` (the default) picks the first that works:

| Mode | Where | Needs |
|---|---|---|
| `systemd-encrypted` | `systemd-creds encrypt` → `/etc/credstore.encrypted/provenum-master.key`, drop-in `/etc/systemd/system/provenum.service.d/master-key.conf` with `LoadCredentialEncrypted=master.key:…` | root, systemd ≥ 250 (Debian 12, Ubuntu 24.04) |
| `systemd` | `/etc/credstore/provenum-master.key` (`0600` root), drop-in with `LoadCredential=master.key:…` | root, systemd |
| `file` | `master_key_file`, default `/etc/provenum/master.key`: as root `root:<service group>` `0640`, otherwise `0600` | — |

The server reads the systemd credential `master.key` from `$CREDENTIALS_DIRECTORY` first, then
`master_key_file`. It refuses a key file that is writable by its group or accessible by others;
`0640` with owner root lets the server read the key through its group without being able to
change it. **The key file must not be inside the data directory**: configuration and `init`
refuse that, so a backup or copy of the data directory never carries the key that opens its
secrets.

The database and the master key belong together, and Provenum never replaces either:

- A master key file without an initialised database (a failed `init`, or a data directory lost or
  not restored): `init` refuses before it writes anything, and the server does not start. Restore
  the data directory that belongs to the key; only if the key is left over from a failed `init`,
  remove it yourself and run `init` again.
- An initialised database without its master key: the server does not start, and `init` refuses
  ("already initialised"). Restore the key from its backup; a new key could not open the stored
  secrets.
- A master key that does not open the database's SSH key (from another installation): the server
  does not start and says so.

`provenum healthcheck` asks the server on this machine for `GET /healthz` (at its `listen`
address; `0.0.0.0` and `::` become loopback) and exits 0 if it answers ok. The Docker image uses
it as its health check.

## Backup

Back up two things, **separately**: the data directory and the master key. Kept together, a
stolen backup reveals every sealed secret; without the key, a restored database cannot open the
SSH key (and later the registry credentials).

- **Data directory** (`/var/lib/provenum`): stop the server and copy the directory, or take a
  consistent online copy with `sqlite3 /var/lib/provenum/provenum.db ".backup /backup/provenum.db"`.
  Copying `provenum.db` alone while the server runs is not consistent (WAL mode).
- **Master key**, once after `init`, to a different place than the data backups (a password
  manager or an offline medium):

  | Mode | Back up |
  |---|---|
  | `file` | `/etc/provenum/master.key` (`base64 /etc/provenum/master.key`) |
  | `systemd` | `/etc/credstore/provenum-master.key` |
  | `systemd-encrypted` | The file in `/etc/credstore.encrypted/` only opens on this host (and its TPM). For a restore elsewhere, export the plain key as root: `systemd-creds decrypt --name=master.key /etc/credstore.encrypted/provenum-master.key - \| base64` |

  To restore on another host, put the key back as `/etc/provenum/master.key`
  (`root:provenum`, `0640`), or encrypt it there again with
  `systemd-creds encrypt --name=master.key <file> /etc/credstore.encrypted/provenum-master.key`
  and the unit drop-in from above.
- If `/etc` is versioned (etckeeper), exclude `/etc/provenum/master.key` and `/etc/credstore/`,
  or the key ends up in the history of `/etc/.git`.

## Configuration

`/etc/provenum/server.yaml` (optional; `--config` names another file, which must then exist).
Unknown keys are an error. Environment variables override the file.

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `listen` | `PROVENUM_LISTEN` | `127.0.0.1:8080` | Address to listen on |
| `data_dir` | `PROVENUM_DATA_DIR` | `/var/lib/provenum` | Database, and the last good download of each feed in `feeds/` |
| `master_key_file` | `PROVENUM_MASTER_KEY_FILE` | `/etc/provenum/master.key` | Master key outside systemd credentials; never inside `data_dir` |
| `tls_cert`, `tls_key` | `PROVENUM_TLS_CERT`, `PROVENUM_TLS_KEY` | — | Serve HTTPS with this certificate (PEM) and key: a key every browser accepts, ECDSA P-256 recommended ([TLS](#tls)) |
| `insecure_http` | `PROVENUM_INSECURE_HTTP` | `false` | Allow plain HTTP on a non-loopback address |
| `scan_interval` | `PROVENUM_SCAN_INTERVAL` | `15m` | Scan every host this often (at least `1m`; `0` only on request) |
| `scan_workers` | `PROVENUM_SCAN_WORKERS` | `32` | Hosts collected at the same time |
| `scan_history` | `PROVENUM_SCAN_HISTORY` | `168h` (7 days) | Keep scan runs this long (at least `1h`); each host's latest run and latest snapshot are always kept |
| `journal_retention` | `PROVENUM_JOURNAL_RETENTION` | `9600h` (400 days) | Keep inventory changes this long (at least `24h`) |
| `stale_after_runs` | `PROVENUM_STALE_AFTER_RUNS` | `3` | A collector is shown as stale after this many failed runs in a row |
| `asset_stale_after` | `PROVENUM_ASSET_STALE_AFTER` | `24h` | A host is shown as stale when it has not been collected for this long (at least `1h`) |
| `apt_lists_max_age` | `PROVENUM_APT_LISTS_MAX_AGE` | `48h` | A fix that a host's apt lists do not offer yet is explained with "apt lists N days old" when the newest list of the host's release is older than this at collection time (its security suite on its own: older than 7 days, or than this if longer, "bookworm-security lists N days old"); such a host's pending updates are then "unknown" instead of "up to date" ([assets.md](assets.md)) (at least `1h`, [ADR 0010](adr/0010-finding-states-priority-kernel.md)) |
| `alerts.epss_min` | `PROVENUM_ALERTS_EPSS_MIN` | `0.5` | A finding with an EPSS score at least this high on a package in use (or holding a privileged program, or of unknown use) is an alert, P1 (more than `0`, at most `1`; `1` turns the class off; [ADR 0015](adr/0015-inventory-first.md), [actions.md](actions.md#priority)) |
| `images.own` | — | — | Images you build, as a list of references or patterns in the syntax of the watchlist's image entries, e.g. `[registry.example/*, ghcr.io/org/*]`: their fixes are an `image-rebuild` action instead of `image-refresh`. An image without a repository digest (built locally) counts as own anyway ([actions.md](actions.md#images-image-refresh-image-rebuild)) |
| `clock_skew_tolerance` | `PROVENUM_CLOCK_SKEW_TOLERANCE` | `5m` | A host whose clock is further off the server's is shown with `clock_skew` in its coverage and logged (at least `10s`). Snapshots are ordered by the server's receipt time either way |
| `collectors_dir` | `PROVENUM_COLLECTORS_DIR` | `/usr/lib/provenum/collectors` | Collectors for SSH temporary mode (`provenum-collect-linux-<arch>`, `SHA256SUMS`) |
| `ssh_temp_dir` | `PROVENUM_SSH_TEMP_DIR` | the SSH user's home | Where SSH temporary mode creates its private run directory on a host |
| `cli_command` | `PROVENUM_CLI_COMMAND` | `provenum` | How the CLI is started where the server runs, written in front of the CLI commands the server's messages, `init` and the web UI show (e.g. `provenum hosts confirm-key NAME` after a key change). The Docker image sets `docker compose exec provenum provenum` ([docker.md](docker.md#the-cli)). Words of letters, digits and `. _ / -` separated by single spaces, at most 200 characters |
| `feeds.offline` | `PROVENUM_FEEDS_OFFLINE` | `false` | Fetch no feeds (air-gapped servers); see [feeds.md](feeds.md) |
| `feeds.contact` | `PROVENUM_FEEDS_CONTACT` | — | Appended to the User-Agent of feed requests; printable ASCII without parentheses, at most 200 characters |
| `feeds.sources.<feed>.interval`, `.max_download_mib`, `.max_size_mib` | — | per feed | Override a feed's check interval (at least `10m`) and size limits ([feeds.md](feeds.md#configuration)) |
| `feeds.sources.debian-tracker.releases` | — | releases with security support | Debian releases to import and match, e.g. `[bookworm, trixie]` ([feeds.md](feeds.md#configuration)) |
| `feeds.sources.ubuntu-osv.releases` | — | `[20.04, 22.04, 24.04, 26.04]` | Ubuntu releases to import, by VERSION_ID, e.g. `[22.04, 24.04]` ([feeds.md](feeds.md#ubuntu-osv)) |
| `log.level` | `PROVENUM_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `log.format` | `PROVENUM_LOG_FORMAT` | `text` | `text` or `json` (to stderr) |

The server listens on loopback by default. Plain HTTP is allowed **only on loopback**
(`127.0.0.0/8`, `::1`, `localhost`). Every other address requires `tls_cert` and `tls_key`,
**private networks included** (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, link-local,
`fd00::/8`), as are `0.0.0.0`, `::` and any other hostname. Otherwise the server refuses to start.
It also checks the address it actually bound to, in case `localhost` resolves elsewhere.
`insecure_http: true` is the explicit exception for a TLS-terminating proxy in front of it,
such as a reverse proxy container on a Docker network; the server then warns at every start.

### TLS

The web UI runs in a browser, so the certificate must be one Chrome, Firefox and Safari accept:
an **ECDSA P-256** key (recommended), ECDSA P-384, or RSA with at least 2,048 bits. The server
checks this at start and refuses to start otherwise, naming the browsers that would refuse the
key. Ed25519 is refused: the CLI, `curl` and loadgen accept an Ed25519 certificate, but no browser
does, and the web UI would fail with `ERR_SSL_VERSION_OR_CIPHER_MISMATCH` (Chrome) or
`SSL_ERROR_NO_CYPHER_OVERLAP` (Firefox). ECDSA P-521 is refused because Chrome does not support it.

A self-signed certificate for a server on a private network (replace the address and name):

```sh
sudo install -d -m 750 -o root -g provenum /etc/provenum/tls
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 365 -nodes \
  -subj /CN=provenum -addext subjectAltName=IP:10.0.0.5,DNS:provenum.internal \
  -keyout /etc/provenum/tls/key.pem -out /etc/provenum/tls/cert.pem
sudo chgrp provenum /etc/provenum/tls/key.pem && sudo chmod 640 /etc/provenum/tls/key.pem
openssl x509 -in /etc/provenum/tls/cert.pem -noout -fingerprint -sha256   # compare in the browser
```

Every name and address clients use must be in `subjectAltName`; browsers ignore the common name.
Clients trust such a certificate by taking it as their CA: `provenum login --ca-file`, the
Ansible role's `provenum_target_ca_file` (`curl --cacert` on the hosts), and loadgen's
`-ca-file`. A browser asks once; check the SHA-256 fingerprint it shows against the one above
before accepting it.

The server speaks TLS 1.2 and 1.3. In TLS 1.2 it accepts only the ECDHE cipher suites with
AES-GCM or ChaCha20-Poly1305 that every current browser offers (Mozilla's "intermediate"
configuration); TLS 1.3 has only such suites. TLS 1.0 and 1.1 are refused.

On SIGINT or SIGTERM the server stops accepting connections and waits up to 15 s for running
requests.

**Web UI.** The server serves the web UI on every path outside `/api/` (`http://127.0.0.1:8080/`
for a local server): so far one overview page with the summary, the action queue and the
selected action's hosts (M4, in progress); it shows counts, the CVEs stay in the CLI's `--raw`
output and the API (ADR 0014). Its fonts are Inter and Space Grotesk (SIL Open Font License 1.1,
texts under `/licenses/`). Its files are
built by `make web` (Node.js 20.19 or later) and embedded in `provenum`; a binary built without
them serves the API only and says so at start and on those paths. Log in with a user's name and
password, such as `admin` and the `admin_password` from `provenum init`
([Authentication](#authentication)).

**Memory.** The packaged `provenum.service` sets `GOMEMLIMIT=400MiB`: near it, Go's garbage
collector runs more often instead of letting the heap grow. It is a safety net, not a hard limit,
and the target is less than 500 MB of memory at 1,000 hosts ([ADR 0013](adr/0013-shared-assessments.md),
measured in [benchmarks.md](benchmarks.md)). For a
larger fleet raise it in a drop-in (`systemctl edit provenum`, `Environment=GOMEMLIMIT=…`).

**Under load the server answers every request**, if need be with a refusal, and never just closes
the connection: a client could not tell whether its snapshot was taken. Snapshot uploads share
one database writer, so the server ingests at most 4 at a time. An upload that finds no free slot
within 15 s is answered with `503 Service Unavailable` and `Retry-After`; nothing of it was
stored, and the client should send it again then (`curl --retry`, see
[hosts.md](hosts.md#upload-hosts)). `Retry-After` gives each refused upload its own time, as in a
queue: behind the uploads already waiting for a slot, one after the other at the rate the server
admits uploads while others wait (measured), at least 10 s and at most 15 minutes. A fleet refused at once comes back spread out instead of all
again. That time reserves no slot, so a host that comes back within it (plus a minute) waits
before the uploads arriving for the first time: otherwise those could keep taking the slots, and
the same host could be refused on every attempt. Each refusal is logged as a warning
(`upload refused: no ingest slot`, with the host). An admitted upload is answered however long the ingest takes
(up to 5 minutes). Any other request that is not done within 50 s is answered with `503` and a JSON
error, before the connection's 60 s write timeout would cut it off. Offline feed bundles
(`feeds export`, `feeds import`) have their own, longer limit.

## Authentication

Every API endpoint except `GET /healthz` and the login requires `Authorization: Bearer <token>`
or a web UI session. The check runs before routing: without valid credentials every path under
`/api/` answers `401`, existing or not. Paths outside `/api/` serve the web UI's files, which
hold no data.

**Web UI sessions.** `POST /api/v1/session` with `{"name": …, "password": …}` checks the password
(argon2id) and sets the session cookie `provenum_session`: `HttpOnly`, `SameSite=Strict`, and
`Secure` except on plain HTTP to a loopback address. A session lasts 12 hours;
`DELETE /api/v1/session` ends it. The server stores only the SHA-256 of the cookie's value.

- **CSRF:** a request with the cookie that is not `GET` or `HEAD`, and the login itself, must carry
  the header `X-Provenum-Request` (any value). A page on another site cannot send it without a CORS
  preflight, which the server never allows; the browser keeps the `SameSite=Strict` cookie off
  cross-site requests as well.
- **Scopes:** a session carries `read` and `plan`. `plan` is for the watchlist the UI changes (M4
  step 2.2, [actions.md](actions.md#watchlist)). The session of an admin user also carries
  `host-setup`: adding a host in SSH installed mode and confirming its first host key, scanning
  named hosts, reading the setup command and discarding a host that was never confirmed nor scanned,
  nothing else ([hosts.md](hosts.md#setup-command),
  [ADR 0019](adr/0019-add-host-in-the-web-ui.md)). The server reads the user's admin flag on every
  request. A session never carries `admin`, no token can carry `host-setup`, and approving an
  operation needs the approval flow of M6, not a scope alone.
- At most 2 password checks run at once (each takes 64 MiB); a login that waits longer than 5 s
  for one is answered with `503` and `Retry-After`. A bearer token in a request wins over a
  cookie.

Tokens have a fixed format, so that secret scanners recognise a leaked token and its kind:

```
pvn_<kind>_<52 characters: 256 random bits><7 characters: CRC-32 checksum>
```

The characters are lower-case base32 (`a`–`z`, `2`–`7`), so a token is one word to copy. Pattern
for scanners (gitleaks, trufflehog, CI rules):

```
\bpvn_(usr|ai|ing)_[a-z2-7]{59}\b
```

The checksum (CRC-32/IEEE over everything before it, base32) lets a scanner tell a real token from
a random match offline, and lets the server reject a mistyped token without a database lookup. It
adds no security; the 256 random bits do. The server stores only the SHA-256 of a token and its
prefix plus 6 characters as a hint (`pvn_usr_k3x9qa`). A token whose prefix names another kind than
the stored one is rejected.

| Kind | Prefix | Scopes it may carry | For |
|---|---|---|---|
| `user` | `pvn_usr_` | `read`, `plan`, `approve`, `admin` | People using the CLI or scripts |
| `ai` | `pvn_ai_` | `read`, `plan` only; **never** `approve` | AI agents via MCP |
| `ingest` | `pvn_ing_` | exactly `ingest`, bound to one host | A host uploading its own snapshots: `provenum hosts ingest-token NAME` ([hosts.md](hosts.md#upload-hosts)) |

The prefix names the kind, which never changes; scopes are shown by `whoami` and the token list.

The rules are checked when a token is created, again on every use, and by constraints in the
database. A token can only create tokens with scopes it carries itself. **No token can approve an
operation on its own:** approval also needs an interactive human session (web UI or
`provenum watch` login), which arrives with plans and approvals in M6.

Token management (scope `admin`). The CLI lists and revokes tokens, never showing a secret or a
part of it:

```sh
provenum tokens list              # ID, name, kind, scopes, dates, status; * marks the CLI's own token
provenum tokens revoke ID         # stops working at once; written to the audit log
```

**A new admin token with the admin password.** When no token with the `admin` scope is left (the
init token lost or revoked), run on the server, as the user the server runs as (also while it runs):

```sh
sudo -u provenum provenum tokens recover          # Docker: docker compose exec provenum provenum tokens recover
```

It reads the admin password from the terminal without echo (never from an argument, a file or the
environment), checks it against the stored argon2 hash and creates a token with the scopes of the
init token (`read`, `plan`, `admin`; `--name`, default `recovered`; `--user`, default `admin`). The
token is shown once, on the terminal only: without a terminal on standard input and output the
command stops before it asks or creates anything. The new token is written to the audit log as
`token.recover`, a wrong password as `token.recover.denied` (actor `local`, never the password or
the token). Older tokens stay valid: check them with `provenum tokens list` and revoke lost ones
with `provenum tokens revoke ID`.

Like `ssh-key`, it reads and writes the database directly, never through the API: over the network
the password gives only a web UI session, which never carries `admin` (ADR 0019, amendment of
2026-12-22). Whoever can run it can already read the database; the password check makes the step
deliberate and leaves a trace in the audit log.

Creating a token is done through the API for now:

```sh
curl -H "Authorization: Bearer $PROVENUM_TOKEN" http://127.0.0.1:8080/api/v1/tokens
curl -H "Authorization: Bearer $PROVENUM_TOKEN" -d '{"name":"claude","kind":"ai","scopes":["read","plan"],"expires_in":"720h"}' \
     http://127.0.0.1:8080/api/v1/tokens            # the response carries the secret, once
curl -X DELETE -H "Authorization: Bearer $PROVENUM_TOKEN" http://127.0.0.1:8080/api/v1/tokens/<id>
```

`GET /api/v1/whoami` shows the calling token (or web UI session), its scopes and its user.

## CLI

CLI commands that call the server (`whoami`, `hosts`, `scan`, …) find it like this:

| Source | Server | Token |
|---|---|---|
| Environment (wins) | `PROVENUM_SERVER` | `PROVENUM_TOKEN` |
| `~/.config/provenum/cli.yaml` (`$XDG_CONFIG_HOME/provenum/cli.yaml`) | `server:` | `token:` |
| Default | `http://127.0.0.1:8080` | — |

```sh
provenum login --server https://provenum.example:8443   # asks for the token without echo
provenum login --server https://provenum.example:8443 < token.txt   # or reads the file's first line
provenum whoami
```

`provenum login` checks the token against the server and writes `cli.yaml` with mode `0600`
(directory `0700`); the CLI warns when the file is readable by group or others. For a server with
a private certificate, `--ca-file ca.pem` stores its CA certificate as `ca_file:` in `cli.yaml`. **Plain `http://` is
accepted only for a loopback server**; anywhere else the token would cross the network
unencrypted. Token creation and revocation are
written to the audit log, never with a secret.
