# Local demo

`make demo` starts a Provenum server on your machine and four SSH targets in Docker containers,
one of them a Docker host with the official `nginx` and `postgres` images, adds them as hosts
and scans them. Use it to try the web UI and the CLI without real servers.

Needs: Go and `make` (as for `make build`), Docker, `curl`, and Node.js 20.19 or later for the web
UI (without it the demo runs without the UI). Nothing is installed on your system.
Everything lives in `./demo-data` and in Docker objects named `provenum-demo-*`.

```sh
make demo          # build, start the server and the targets, add and scan the hosts
                   # web UI: http://127.0.0.1:8090/, user admin, password on the admin_password
                   # line of demo-data/init-credentials.txt
. demo-data/env    # use the demo's CLI configuration in this shell
provenum hosts list
make demo-down     # stop the server, remove the containers; keeps ./demo-data
make demo-clean    # remove everything: containers, images, host key volumes, ./demo-data
```

`make demo` can be run again at any time: it starts what is not running, recreates the
containers, and keeps the server's data and the hosts. Rebuilt collectors are picked up by the
running server on the next scan; a rebuilt server (or web UI) only after `make demo-down` and
`make demo`.

For work on the web UI, `cd web && npm run dev` serves it with hot reload on
`http://127.0.0.1:5173/` and sends `/api` to the demo server.

## What runs

| Host | Image | Mode | SSH |
|---|---|---|---|
| `demo-debian12` | `debian:bookworm-20260824` | `ssh-installed`: user `provenum-collect` (a host added before 2026-12-22 keeps `provenum`), forced command, sudo only for `provenum-collect` (what the `provenum_target` role sets up) | `127.0.0.1:2201` |
| `demo-debian13` | `debian:trixie-20260824` | `ssh-installed` | `127.0.0.1:2202` |
| `demo-ubuntu2404` | `ubuntu:24.04` | `ssh-temporary`: user `demo` with passwordless sudo; the collector is copied for each scan and removed afterwards | `127.0.0.1:2203` |
| `demo-docker` | `debian:bookworm-20260824` with Debian's `docker.io` | `ssh-installed`; runs its own Docker daemon (Docker in Docker) with four containers | `127.0.0.1:2204` |

- **Server:** `./bin/provenum server` on `http://127.0.0.1:8090`, with its own database and master
  key in `./demo-data` (log: `demo-data/server.log`). It runs on your machine, not in a container,
  because the server accepts plain HTTP only on a loopback address; in a container it would need
  TLS.
- **Targets** (`tools/demo/target.Dockerfile`): `openssh-server` and `sudo` on each image. The
  Debian targets are a host that has not been upgraded for a while: base image and packages
  (`curl`, `nginx`, `php-cli`) are at the state of 2026-08-24, installed from
  [snapshot.debian.org](https://snapshot.debian.org/), as on the M3a snapshot host. Their apt
  sources are the current Debian mirrors again, and `make demo` runs `apt-get update` in every
  container, so apt offers today's fixes: package upgrades, some of them for known exploited
  vulnerabilities (CISA KEV). nginx runs in them, so the in-use data has a service to show (a
  process: there is no systemd). In installed mode the collector from `./bin/collectors` is mounted
  read-only at `/usr/bin/provenum-collect`.
- **The Docker host** (`demo-docker`) runs its own `dockerd` and in it four official images at a
  fixed digest, pulled by digest and tagged with their version: `web` from `nginx:1.30.4` (trixie,
  built 2026-09-03) and `db` from `postgres:17.10-bookworm` (built 2026-08-05). Both are older than
  Debian's current packages, so their findings are "fixed in Debian: pull or rebuild the image";
  `nginx` from nginx.org and PostgreSQL from PGDG are "not from Debian"; the fixed findings make an
  `image-refresh` action per image, P0 with a finding in CISA KEV
  ([actions.md](actions.md#images-image-refresh-image-rebuild)). `app` from
  `php:8.3.37-apache` (built 2026-11-24) and `api` from `node:22.24.0-bookworm-slim` (built
  2026-12-09) build PHP and Node.js from source: no package list holds them, and the images
  declare their versions (`PHP_VERSION`, `NODE_VERSION`), which the search finds
  ([where.md](where.md#versions-an-image-declares)). Its own
  `dockerd` needs a **privileged** container (`--privileged`) and keeps `/var/lib/docker` in the
  volume `provenum-demo-docker-lib`, so the images are pulled once. The pulls need network access
  to Docker Hub; without it the host runs no containers.
- **The collector runs as root, as on a real host:** the containers get the capability
  `SYS_PTRACE`, which Docker withholds by default and without which even root may not read the
  memory maps of every process (the `procmaps` collector).
- **Host keys are not trusted on first use**, as with real hosts: the script reads each container's
  fingerprint with `docker exec` (on the host itself) and passes it to `provenum hosts add
  --fingerprint`. The host keys are kept in Docker volumes, so recreated containers keep them.
- **CLI:** logged in as the admin user with the token from `demo-data/provenum-init-token.txt`
  (`provenum login < FILE`); the token is never printed. `. demo-data/env` sets `XDG_CONFIG_HOME` to `demo-data/config`, so your
  own `~/.config/provenum/cli.yaml` is not touched.

Ports: `DEMO_PORT=8091 make demo` moves the server, `DEMO_SSH_PORT_BASE=2301` the targets.

Containers:

```sh
provenum hosts workloads demo-docker         # web (nginx:1.30.4) and db (postgres:17.10-bookworm)
provenum where nginx                         # nginx in the container: from nginx.org, not assessed
provenum where php '<8.3.40'                 # the php image's PHP 8.3.37, declared by the image: in range
provenum where node                          # Node.js 22.24.0 in the api container (NODE_VERSION)
provenum where openssl                       # the containers' openssl: fixed in Debian, pull or rebuild the image
provenum actions                             # image actions among the alerts (a KEV finding, or one you watch)
provenum actions --kind image-refresh --priority all   # every image action, routine ones too
provenum watchlist add --package openssl      # a watched package in a container makes its image action P1
provenum watchlist add --image postgres       # every open finding in the postgres containers, P1
provenum watchlist list                       # where each entry stands, on hosts and in containers
```

## Things to try

```sh
provenum hosts list                          # mode, host key, last scan, coverage, OS
provenum hosts show demo-debian12            # JSON: keys, coverage per collector
provenum hosts packages demo-debian12 | head
provenum scan demo-debian13                  # scan now (the server also scans every 15 minutes)
provenum journal --host demo-debian13        # what changed, from the first scan on
provenum feeds                               # feed state and data sources
provenum actions --summary                   # where the fleet stands, and what no action covers
provenum actions                             # what to do, most urgent first (after the feeds' first sync)
provenum actions show ID --raw               # an action's hosts and the evidence
```

See a change in the journal:

```sh
docker exec provenum-demo-debian13 sh -c 'apt-get install -y -qq jq >/dev/null'
provenum scan demo-debian13
provenum journal --host demo-debian13
```

Try a host key change (the host is not contacted again until you confirm the new key):

```sh
docker rm -f provenum-demo-debian12
docker volume rm provenum-demo-debian12-keys      # the container's host keys
make demo                                         # recreates the container with a new key
provenum scan demo-debian12                       # fails: host_key_mismatch
docker exec provenum-demo-debian12 ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
provenum hosts confirm-key demo-debian12 --fingerprint SHA256:…
```

## What to expect from containers as hosts

- Coverage shows what containers lack: `systemd` is `unsupported` (no systemd running), and
  Docker and Podman are `skipped`. Services therefore show as processes, not as units.
- The kernel is your machine's kernel (on WSL: `…-microsoft-standard-WSL2`), not a Debian package,
  so kernel advisories are not matched and no reboot action appears (see [findings.md](findings.md));
  a kernel case needs a VM, such as the M3a snapshot host (`tools/testvm/hetzner`).
- On the first start the server downloads the feeds, the Debian Security Tracker included (about
  100 MB, a few minutes; `provenum feeds` shows the state). Findings are computed then; a CLI to
  list them comes with `provenum actions` (ROADMAP M3a). The Ubuntu host shows "no advisory data
  for Ubuntu" until Ubuntu is supported (M3b).
- The Debian hosts get more findings over time: the snapshot date is fixed, the mirrors move on.
- `apt-get update` needs network access; without it the fixes show as not installable (an
  `apt-sources` action per host), which is what Provenum reports for such a host.

## Not for production

The demo's admin token, master key and server SSH key are in `./demo-data` on your disk, the
Ubuntu target lets the server key become root, the Docker host runs privileged (it can do
anything on your Docker engine's machine), and the server has no TLS. Use
[install.md](install.md) for a real installation.
