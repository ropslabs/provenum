# `provenum server` and `provenum init`

`provenum` is the server and admin CLI. It never runs on inventoried hosts; they run
[`provenum-collect`](collect.md) ([ADR 0006](adr/0006-separate-collector-binary.md)).

## First start

```sh
sudo provenum init --service-user provenum   # once
sudo systemctl daemon-reload                  # if init wrote a unit drop-in
sudo systemctl start provenum
```

For a development setup without root:

```sh
make run-server          # init into ./dev-data on first run, then serve on 127.0.0.1:8080
```

`provenum init`:

1. creates the data directory with mode `0700` (it refuses an existing one that group or others
   can access) and the SQLite database (`provenum.db`, `0600`);
2. creates the **master key** (32 random bytes, see below);
3. creates the admin user with an argon2id password hash: from `--admin-password-file` (at least
   12 characters) or generated (24 random characters);
4. creates a **bootstrap API token** with the scopes `read`, `plan` and `admin`, not `approve`;
5. creates the server's **SSH key** (Ed25519), sealed with the master key;
6. prints the admin password (if generated), the token and the `authorized_keys` line for SSH
   installed mode, **once**. Only hashes and sealed values are stored.

All database changes happen in one transaction. `init` refuses to run on an initialised data
directory and changes nothing then. When run as root it needs `--service-user` (normally
`provenum`); the data directory is handed to that user, credentials stay root's.

### Master key

The master key seals secrets in the database (today the SSH private key, later registry
credentials). It is never stored in the database. `--master-key` chooses where it goes;
`auto` (the default) picks the first that works:

| Mode | Where | Needs |
|---|---|---|
| `systemd-encrypted` | `systemd-creds encrypt` → `/etc/credstore.encrypted/provenum-master.key`, drop-in `/etc/systemd/system/provenum.service.d/master-key.conf` with `LoadCredentialEncrypted=master.key:…` | root, systemd ≥ 250 (Debian 12, Ubuntu 24.04) |
| `systemd` | `/etc/credstore/provenum-master.key` (`0600` root), drop-in with `LoadCredential=master.key:…` | root, systemd |
| `file` | `<data dir>/master.key` (`0600`) | — |

The server reads the systemd credential `master.key` from `$CREDENTIALS_DIRECTORY` first, then
`<data dir>/master.key`, which it refuses if group or others can access it. With
`systemd-encrypted` the key on disk is bound to the host (and the TPM, if there is one); a copy of
the disk or a backup alone does not reveal it. With `file`, back up the key **separately** from
the database: without it, the sealed secrets cannot be opened.

If `init` fails after storing the key but before writing the database, the next `init` names the
leftover key file; remove it and run `init` again.

## Configuration

`/etc/provenum/server.yaml` (optional; `--config` names another file, which must then exist).
Unknown keys are an error. Environment variables override the file.

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `listen` | `PROVENUM_LISTEN` | `127.0.0.1:8080` | Address to listen on |
| `data_dir` | `PROVENUM_DATA_DIR` | `/var/lib/provenum` | Database and (in `file` mode) master key |
| `tls_cert`, `tls_key` | `PROVENUM_TLS_CERT`, `PROVENUM_TLS_KEY` | — | Serve HTTPS (TLS 1.2 or later) |
| `insecure_http` | `PROVENUM_INSECURE_HTTP` | `false` | Allow plain HTTP on a non-loopback address |
| `log.level` | `PROVENUM_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `log.format` | `PROVENUM_LOG_FORMAT` | `text` | `text` or `json` (to stderr) |

The server listens on loopback by default. Any other address requires `tls_cert` and `tls_key`,
or an explicit `insecure_http: true` (for a TLS-terminating proxy on the same host); it refuses
to start otherwise.

On SIGINT or SIGTERM the server stops accepting connections and waits up to 15 s for running
requests. This build has no web UI yet; the server says so at start and serves the API only.

## Authentication

Every endpoint except `GET /healthz` requires `Authorization: Bearer <token>`. The check runs
before routing: without a valid token every path answers `401`, existing or not.

Tokens look like `prov_` + 43 characters (256 random bits). The server stores only their SHA-256
and the first 11 characters as a hint. Kinds and scopes:

| Kind | Scopes it may carry | For |
|---|---|---|
| `user` | `read`, `plan`, `approve`, `admin` | People using the CLI or scripts |
| `ai` | `read`, `plan` only; **never** `approve` | AI agents via MCP |
| `ingest` | exactly `ingest`, bound to one host | A host uploading its own snapshots (created with the host) |

The rules are checked when a token is created, again on every use, and by constraints in the
database. A token can only create tokens with scopes it carries itself. **No token can approve an
operation on its own:** approval also needs an interactive human session (web UI or
`provenum watch` login), which arrives with plans and approvals in M6.

Token management (scope `admin`):

```sh
curl -H "Authorization: Bearer $PROVENUM_TOKEN" http://127.0.0.1:8080/api/v1/tokens
curl -H "Authorization: Bearer $PROVENUM_TOKEN" -d '{"name":"claude","kind":"ai","scopes":["read","plan"],"expires_in":"720h"}' \
     http://127.0.0.1:8080/api/v1/tokens            # the response carries the secret, once
curl -X DELETE -H "Authorization: Bearer $PROVENUM_TOKEN" http://127.0.0.1:8080/api/v1/tokens/<id>
```

`GET /api/v1/whoami` shows the calling token and its user. Token creation and revocation are
written to the audit log, never with a secret.
