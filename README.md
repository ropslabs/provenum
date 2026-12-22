# Provenum

**Know what to do today to keep your Linux fleet secure and current.**

*No agents required. Agents supported when needed.*

Provenum inventories Linux hosts, systemd units and containers, matches them against
distro-correct vulnerability, end-of-life and version data, and turns the results into a short,
prioritised queue of **actions** — "upgrade openssl on 41 hosts: closes 3 CVEs, 1 actively
exploited, 6 services need a restart" — instead of a wall of CVEs. Every priority comes with
a plain-English reason.

Point the server at your existing hosts over SSH (or import an Ansible inventory) and see the
first actions within minutes, without installing a service on production machines.

## Status

> **Pre-alpha — not for production.** There is no release yet. Data formats, the API, the CLI and
> the database schema change without notice or migration path, and the code has had no external
> security review. Do not point it at hosts or networks you depend on.

See [docs/ROADMAP.md](docs/ROADMAP.md) for what is being built and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how. Security reports: [SECURITY.md](SECURITY.md);
repository settings: [docs/repository.md](docs/repository.md).

What works today (milestone M3a, in progress):
- inventory of hosts over SSH, by snapshot upload or from an Ansible inventory: packages, systemd
  units, containers (Docker, Podman) and the libraries running processes use;
- vulnerability matching for **Debian 12 and 13** hosts against the Debian Security Tracker,
  prioritised with CISA KEV and FIRST EPSS, and the action queue in the CLI
  (`provenum actions`).

Checked on a Debian 12 test host frozen at 2026-06-01: every one of 5,513 CVEs fixed since then
was found, without a false positive in the hand-checked sample, and 8,019 open findings became one
action ([benchmarks](docs/benchmarks.md#snapshot-host-findings--actions)).

The web UI is in progress (M4): login and an overview with the summary, the action queue and
the selected action's hosts so far.

Not yet: Ubuntu advisory matching, matching of container images, the optional agent
and any remediation. Targeted for v0.1: Debian 11–13, Ubuntu LTS (22.04, 24.04, 26.04), Docker
and Podman, systemd.

## Quickstart

### With Docker

The server runs in a container (linux/amd64 only; no image is published yet, so it is built from
this repository). Details: [docs/docker.md](docs/docker.md).

```sh
docker compose build
docker compose run --rm provenum init    # once: shows admin password, token and public SSH key on the terminal only
docker compose up -d                     # then open http://127.0.0.1:8080 and log in as admin
```

- The port is published on `127.0.0.1` only and speaks plain HTTP. **Do not make it public
  without TLS.** For a server on another machine, use an SSH tunnel:
  `ssh -N -L 8080:127.0.0.1:8080 user@server`, then open <http://127.0.0.1:8080>.
- **Back up the two volumes, separately.** `provenum_data` holds the database with the server's
  private SSH key (sealed), `provenum_key` the master key that opens it: together they give access
  to every host that trusts the server ([backup](docs/docker.md#backup)).
- **`docker compose down -v` deletes the data, the master key and the SSH key.** `down` without
  `-v`, restarts and image updates keep them.
- The server's public SSH key, at any time: `docker compose exec provenum provenum ssh-key`.

### Trying it locally

Without touching any real host:

```sh
make demo             # a server and three SSH targets in Docker containers (docs/demo.md)
```

or inventory a single host:

```sh
make build
sudo ./bin/provenum-collect --pretty
```

See [docs/collect.md](docs/collect.md) for what is collected (and what never is).

## Building from source

Requires Go (see `go.mod`), `make`, and a C compiler for `make test` (the race detector needs cgo;
the binary itself is built with `CGO_ENABLED=0`). The test targets print a summary line when
everything passed and only the failed tests with their output when not.

```sh
make build            # ./bin/provenum (server, admin CLI) and ./bin/provenum-collect (inventoried hosts)
./bin/provenum version
./bin/provenum-collect -version
make test lint vuln
make demo             # local demo: server and three SSH targets in Docker (docs/demo.md)
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
