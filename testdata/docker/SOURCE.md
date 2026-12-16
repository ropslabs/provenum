# Docker Engine API recordings

Recorded 2026-12-02 from a development machine (Docker 29.8.1, API 1.56, containerd image
store) with `curl --unix-socket /run/docker.sock http://localhost/v1.41/...`, against three
throwaway containers labelled `provenum.test=1`:

- `demo-web-1`: Docker Compose project `demo`, service `web`, image `debian:12-slim`, running
- `provenum-fixture-ubuntu`: `ubuntu:24.04`, running
- `provenum-fixture-stopped`: `debian:12`, created but never started

| File | Endpoint |
|---|---|
| `version.json` | `GET /version` |
| `containers_json.json` | `GET /v1.41/containers/json?all=true&filters={"label":["provenum.test=1"]}` |
| `inspect_<name>.json` | `GET /v1.41/containers/<id>/json` |
| `image_<ref>.json` | `GET /v1.41/images/<ref>/json` |

Recorded 2026-12-16 from the demo's Docker host (`tools/demo`, Docker in Docker, API 1.41), for
the image metadata (ROADMAP M4 step 2.6):

- `image_nginx_1.30.4.json`: `GET /v1.41/images/nginx:1.30.4/json`
- `image_postgres_17.10-bookworm.json`: `GET /v1.41/images/postgres:17.10-bookworm/json`

Anonymisation and test markers (everything else is unmodified):

- Compose `working_dir` / `config_files` labels: local path replaced by `/srv/compose/demo`.
- MAC addresses replaced by `02:42:ac:11:00:0x`. IPs are Docker's default bridge range.
- `KernelVersion` in `version.json` replaced by `6.1.0-28-amd64`.
- `Config.Env` of each inspect response gained `FIXTURE_SECRET=fixture-secret-must-not-appear`;
  tests assert this value never reaches a snapshot. `Config.Env` of the nginx and postgres image
  responses gained the same entry.

API reference: https://docs.docker.com/reference/api/engine/
