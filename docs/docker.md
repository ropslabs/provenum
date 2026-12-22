# Running Provenum with Docker

The repository has a `Dockerfile` and a `compose.yaml` for the Provenum server. The image is built
and tested for **linux/amd64 only**; arm64 is not built. No image is published yet: build it from
the repository (GitHub Container Registry follows with the release).

## First start

Docker Engine with the Compose plugin is needed.

```sh
git clone https://github.com/ropslabs/provenum && cd provenum
docker compose build
docker compose run --rm provenum init    # once
docker compose up -d
```

`init` shows the admin password, the admin API token and the server's public SSH key **on the
terminal only**. Nothing of it is written to a file, and the database keeps only hashes and sealed
values. Copy the password and token into a password manager before you close the terminal. `init`
refuses to run without a terminal (`docker compose run -T`), so the secrets can never go into a
pipe or a log.

Then open <http://127.0.0.1:8080> and log in as `admin` with that password.

Starting the server before `init` fails with this message:

```
provenum is not initialised (…): run `provenum init` first (with Docker Compose: docker compose run --rm provenum init)
```

A second `init` refuses and changes nothing.

## What runs where

| | |
|---|---|
| User | `nonroot` (65532), no capabilities, `no-new-privileges` |
| Root file system | read-only; the two volumes are the only places the server writes to |
| Port | `127.0.0.1:8080` on the Docker host, plain HTTP (`PROVENUM_PORT` sets another port) |
| Not used | `docker.sock`, `privileged`, host network |
| Memory | `GOMEMLIMIT=400MiB`, as in the packaged unit ([server.md](server.md)) |
| Collectors | `provenum-collect` for amd64 and arm64 in `/usr/lib/provenum/collectors`, for SSH temporary mode ([hosts.md](hosts.md)) |
| Health check | `provenum healthcheck` (the image has no shell or curl) |

The server reaches hosts over SSH from inside the container (Go's SSH client, no `ssh` program),
so the hosts must be reachable from the Docker network.

### Volumes

| Volume | Mount point | Holds |
|---|---|---|
| `provenum_data` | `/var/lib/provenum` | the database (inventory, users, the server's **private SSH key**, sealed), feed downloads, SQLite's temporary files |
| `provenum_key` | `/etc/provenum/key` | `master.key`, the key that opens the sealed secrets in the database |

They are kept apart on purpose ([server.md](server.md#master-key)): neither opens the private SSH
key alone. Large temporary files go into the data volume (`TMPDIR=/var/lib/provenum`), not into
memory. A feed download is stored in `feeds/` there while it is imported.

Both mount points belong to user 65532 with mode 0700 in the image, and Docker gives a new volume
that owner and mode. Where a mount point arrives with mode 0755 instead (a bind mount, another
runtime), `init` closes it to 0700 if it is empty and refuses it if it holds something. A volume or
bind mount the user 65532 cannot write to fails at `init` with that reason.

The server never creates a missing half. If the master key is missing next to an initialised
database, or the key exists without a database (one volume restored without the other), the
server and `init` stop with an explanation and change nothing; restore the missing volume from its
backup.

## Remote servers: SSH tunnel

The port is published on `127.0.0.1` only, because the server speaks plain HTTP. **Do not publish
it on another address without TLS**: the login password and the session would cross the network in
clear. To use a server on another machine, open a tunnel from your workstation:

```sh
ssh -N -L 8080:127.0.0.1:8080 user@provenum-server
```

and open <http://127.0.0.1:8080> on the workstation.

## The public SSH key

```sh
docker compose exec provenum provenum ssh-key                     # public key and authorized_keys line
docker compose exec provenum provenum ssh-key --authorized-keys   # only the line, for scripts
```

The private key is never shown.

## The CLI

`docker compose exec provenum provenum where openssl` does not work: the CLI needs a token, the
container has no writable place to store one (`provenum login`), and a token must not be passed in
an environment variable. Use the web UI. A CLI in the container is on the roadmap.

## Backup

The two volumes together hold the server's private SSH key and the key that opens it: **anyone with
both can log in to every host that trusts the server**. Back them up **separately**, as
[server.md](server.md#backup) describes for the packaged server.

```sh
docker compose stop
# Data: an archive (keep it where the master key is not)
docker run --rm -v provenum_data:/v:ro -v "$PWD":/b busybox tar -czf /b/provenum-data.tgz -C /v .
# Master key: once, into a password manager or onto an offline medium
docker run --rm -v provenum_key:/v:ro busybox base64 /v/master.key
docker compose start
```

To restore, create empty volumes, unpack the archive (as root, which keeps the owner 65532) and
write the key back (paste the base64 text, then Ctrl-D):

```sh
docker compose create
docker run --rm -v provenum_data:/v -v "$PWD":/b:ro busybox tar -xzf /b/provenum-data.tgz -C /v
docker run --rm -i -v provenum_key:/v busybox sh -c \
  'base64 -d > /v/master.key && chown 65532:65532 /v/master.key && chmod 600 /v/master.key'
docker compose up -d
```

**`docker compose down -v` deletes both volumes**: the inventory, the master key and the server's SSH
key. Every host would then need the new key of a new `init`. `docker compose down` without `-v`
keeps them.

## Updates and restarts

Restarts (`docker compose restart`) and updates keep the database, the SSH key and web sessions:

```sh
git pull
docker compose build
docker compose up -d       # replaces the container, keeps both volumes
```

## Configuration

Settings come from environment variables in `compose.yaml` (`environment:`) or from a configuration
file mounted read-only at `/etc/provenum/server.yaml`; every setting is in
[server.md](server.md#configuration). Never put secrets into either. The image sets:

| Variable | Value |
|---|---|
| `PROVENUM_LISTEN` | `0.0.0.0:8080` (inside the container) |
| `PROVENUM_INSECURE_HTTP` | `true`: plain HTTP on that address; `compose.yaml` publishes it on loopback only |
| `PROVENUM_DATA_DIR` | `/var/lib/provenum` |
| `PROVENUM_MASTER_KEY_FILE` | `/etc/provenum/key/master.key` |
| `PROVENUM_INIT_TERMINAL_ONLY` | `true`: `init` writes no credentials or token file |
| `TMPDIR` | `/var/lib/provenum` |
| `GOMEMLIMIT` | `400MiB` |

## Memory, disk and time

Measured on the development machine (WSL2, 6-core laptop, 2026-12-22, not a reference), with the
default releases and feeds:

| From `init` to | |
|---|---|
| `init` done (`docker compose run`) | 2.2 s |
| first web login (after `docker compose up -d`) | 4.9 s |
| first Debian import done (`debian-tracker`, 157,056 records) | 20 s |
| first Ubuntu import done (`ubuntu-osv`, 209,338 records) | 2 min 15 s |

| Resource | |
|---|---|
| Peak memory of the server process (VmHWM) | 228 MiB |
| Peak memory of the container (cgroup `memory.peak`, with page cache) | 433 MiB |
| Data volume after the first imports | 252 MB (database 153 MB, feed downloads 90 MB) |
| Image | 55 MB (uncompressed) |

The page cache in the container's peak is reclaimable; a memory limit below about 512 MiB is not
tested. The database grows with the second Ubuntu import (two generations during the import,
[benchmarks.md](benchmarks.md#ubuntu-advisory-import)): keep at least 1 GB free for the data volume
(an estimate, not measured).

## Tests

`make docker` builds `provenum:local`; `make docker-test` runs `scripts/docker-test.sh` against it
(also in CI, job "Docker image"): start without `init`, `init` without and with a terminal, a
second `init`, start, health check, web login, `ssh-key`, a restart, a replaced container with the
same volumes, both half installations, mount points with mode 0755 and a volume owned by root. It
fetches no feeds.
