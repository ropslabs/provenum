#!/bin/sh
# Local demo environment (docs/demo.md): a Provenum server on 127.0.0.1 and
# four SSH targets in Docker containers, one of them a Docker host that runs
# the official nginx, postgres, php and node images (Docker in Docker). Called by `make demo`,
# `make demo-down` and `make demo-clean`; binaries are built by make.
#
#   demo.sh up      start (or restart) everything, add and scan the hosts
#   demo.sh down    stop the server and remove the containers; keep the data
#   demo.sh clean   down, then delete the demo data, the host key volumes and the images
#
# Nothing outside the repository and Docker objects named provenum-demo-*
# is touched. Secrets (admin token) are never printed: `provenum login` reads
# the token from the token file init writes (only the token, 0600).
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[ -n "$ROOT" ] && [ -f "$ROOT/go.mod" ] || {
	echo "demo: repository root not found" >&2
	exit 1
}
DEMO="$ROOT/demo-data"
BIN="$ROOT/bin/provenum"
PORT=${DEMO_PORT:-8090}
SERVER="http://127.0.0.1:$PORT"

# The Debian targets are at the state of this date (snapshot.debian.org, base
# image of the same date): older than the current mirrors, so that apt
# offers fixes for them, among them a known exploited vulnerability (brotli,
# CVE-2026-111497, fixed 2026-10-23). See target.Dockerfile.
SNAPSHOT=20260824
PACKAGES=ca-certificates,curl,nginx,php-cli

# name | image | mode | SSH port on 127.0.0.1 | snapshot | packages (comma-separated)
TARGETS="debian12|debian:bookworm-$SNAPSHOT|ssh-installed|${DEMO_SSH_PORT_BASE:-2201}|$SNAPSHOT|$PACKAGES
debian13|debian:trixie-$SNAPSHOT|ssh-installed|$((${DEMO_SSH_PORT_BASE:-2201} + 1))|$SNAPSHOT|$PACKAGES
ubuntu2404|ubuntu:24.04|ssh-temporary|$((${DEMO_SSH_PORT_BASE:-2201} + 2))||
docker|debian:bookworm-$SNAPSHOT|ssh-installed|$((${DEMO_SSH_PORT_BASE:-2201} + 3))|$SNAPSHOT|ca-certificates,curl,docker.io"

# The containers of the Docker host (demo-docker): official images at a
# fixed digest from before the brotli fix (built 2026-09-03 and 2026-08-05,
# Docker Hub), so their packages have fixes in Debian, nginx.org's nginx
# and PGDG's PostgreSQL are not from Debian, and the container alerts have
# something to show. Pulled by digest and tagged with their version, so the
# containers show the version tag. The php and node images (2026-11-24 and
# 2026-12-09) build PHP and Node.js from source: no package holds them, the
# images declare their versions (PHP_VERSION, NODE_VERSION), which
# `provenum where php '<8.3.40'` finds.
# name | image (tag) | digest | docker run options | command
CONTAINERS="web|nginx:1.30.4|sha256:d5792f71a9496b833bc08ea834a758c46e2b6a6306c10f4be926f38a656cdc1c|
db|postgres:17.10-bookworm|sha256:9b18b78397054fce88a9552e9d5a3ad5bb7fd258c5b3cc1c5028e46373d6ea8f|-e POSTGRES_HOST_AUTH_METHOD=trust
app|php:8.3.37-apache|sha256:28e8ffe3a7265b554113c252d42f1367edcc7f2d4d925f87c31b8529e1e58fcd|
api|node:22.24.0-bookworm-slim|sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070||node -e setInterval(Object,1e9)"

say() { printf '==> %s\n' "$*"; }
die() {
	printf 'demo: %s\n' "$*" >&2
	exit 1
}

# The server and the CLI of the demo use only demo-data: their own data
# directory, master key and CLI configuration (never ~/.config/provenum).
server_env() {
	env PROVENUM_DATA_DIR="$DEMO/data" PROVENUM_MASTER_KEY_FILE="$DEMO/master.key" \
		PROVENUM_COLLECTORS_DIR="$ROOT/bin/collectors" PROVENUM_LISTEN="127.0.0.1:$PORT" "$@"
}
cli() { XDG_CONFIG_HOME="$DEMO/config" PROVENUM_SERVER="$SERVER" "$BIN" "$@"; }

arch() {
	case $(docker info --format '{{.Architecture}}') in
	x86_64 | amd64) echo amd64 ;;
	aarch64 | arm64) echo arm64 ;;
	*) die "unsupported Docker architecture" ;;
	esac
}

server_running() {
	[ -f "$DEMO/server.pid" ] || return 1
	pid=$(cat "$DEMO/server.pid")
	[ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

up() {
	command -v docker >/dev/null || die "docker is needed"
	[ -x "$BIN" ] || die "$BIN missing: run make demo"
	mkdir -p "$DEMO"
	chmod 700 "$DEMO"

	if [ ! -f "$DEMO/data/provenum.db" ]; then
		say "initialising the demo server in demo-data/"
		server_env "$BIN" init --master-key file --config /dev/null \
			--credentials-file "$DEMO/init-credentials.txt" >"$DEMO/init.txt"
	fi
	keyline=$(grep -o 'restrict,command=.*' "$DEMO/init.txt" | head -n 1)
	[ -n "$keyline" ] || die "no authorized_keys line in demo-data/init.txt"

	if server_running; then
		say "server already running on $SERVER"
	else
		say "starting the server on $SERVER (log: demo-data/server.log)"
		# env replaces itself with the server, so $! is the server's PID.
		nohup env PROVENUM_DATA_DIR="$DEMO/data" PROVENUM_MASTER_KEY_FILE="$DEMO/master.key" \
			PROVENUM_COLLECTORS_DIR="$ROOT/bin/collectors" PROVENUM_LISTEN="127.0.0.1:$PORT" PROVENUM_LOG_LEVEL=info \
			"$BIN" server --config /dev/null </dev/null >"$DEMO/server.log" 2>&1 &
		echo $! >"$DEMO/server.pid"
		i=0
		until curl -fsS "$SERVER/healthz" >/dev/null 2>&1; do
			i=$((i + 1))
			[ "$i" -lt 60 ] || die "server did not start; see demo-data/server.log"
			server_running || die "server exited; see demo-data/server.log"
			sleep 0.5
		done
	fi

	if [ ! -f "$DEMO/config/provenum/cli.yaml" ]; then
		say "logging the demo CLI in (demo-data/config)"
		if [ ! -f "$DEMO/provenum-init-token.txt" ]; then
			echo "demo: demo-data was initialised before init wrote a token file; run make demo-clean" >&2
			exit 1
		fi
		cli login --server "$SERVER" <"$DEMO/provenum-init-token.txt" >/dev/null
	fi

	collector="$ROOT/bin/collectors/provenum-collect-linux-$(arch)"
	[ -x "$collector" ] || die "$collector missing: run make demo"

	echo "$TARGETS" | while IFS='|' read -r name image mode port snapshot packages; do
		tag="provenum-demo-target:$name"
		if [ -n "$snapshot" ]; then
			say "building $tag from $image, packages from snapshot.debian.org at $snapshot"
		else
			say "building $tag from $image"
		fi
		docker build -q -t "$tag" --build-arg BASE="$image" --build-arg SNAPSHOT="$snapshot" \
			--build-arg PACKAGES="$(echo "$packages" | tr ',' ' ')" \
			-f "$ROOT/tools/demo/target.Dockerfile" "$ROOT/tools/demo" >/dev/null
		container="provenum-demo-$name"
		docker rm -f "$container" >/dev/null 2>&1 || true
		mount=""
		if [ "$mode" = ssh-installed ]; then
			mount="--volume=$collector:/usr/bin/provenum-collect:ro"
		fi
		# The user the server logs in as: a host that exists keeps its stored
		# user (provenum for one added before 2026-12-22).
		user=provenum-collect
		[ "$mode" = ssh-temporary ] && user=demo
		stored=$(cli hosts show "demo-$name" 2>/dev/null | sed -n 's/^ *"user": "\([a-z0-9_-]*\)",*$/\1/p') || true
		[ -z "$stored" ] || user=$stored
		say "starting $container ($image, $mode, user $user, ssh on 127.0.0.1:$port)"
		# SYS_PTRACE: root in the container may read every process's memory
		# maps, as root on a real host (procmaps, the in-use data); Docker
		# withholds it by default.
		# The Docker host runs its own dockerd (Docker in Docker): that needs
		# a privileged container, and /var/lib/docker on a volume (overlayfs
		# does not stack on the container's own), which also keeps the
		# pulled images when the container is recreated.
		dind=""
		if [ "$name" = docker ]; then
			dind="--privileged --volume=provenum-demo-docker-lib:/var/lib/docker"
		fi
		# shellcheck disable=SC2086 # $mount and $dind are options or empty
		docker run -d --name "$container" --hostname "demo-$name" --label provenum-demo=1 --cap-add SYS_PTRACE \
			-p "127.0.0.1:$port:22" -e MODE="$mode" -e KEYLINE="$keyline" -e TARGET_USER="$user" \
			--volume "provenum-demo-$name-keys:/keys" $mount $dind "$tag" >/dev/null

		# The fingerprint is read on the host itself (docker exec), as
		# docs/hosts.md asks: never trusted on first use.
		fp=""
		i=0
		while [ -z "$fp" ]; do
			fp=$(docker exec "$container" ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | awk '{print $2}') || true
			i=$((i + 1))
			[ "$i" -lt 60 ] || die "$container did not come up: docker logs $container"
			[ -n "$fp" ] || sleep 1
		done
		# Current package lists, as on a maintained host: apt then offers the
		# fixes (without lists Provenum reports them as not installable).
		say "apt-get update in $container"
		docker exec "$container" apt-get -o Acquire::Retries=3 update -qq >/dev/null ||
			say "apt-get update failed in $container (no network?): fixes show as not installable"
		if [ "$name" = docker ]; then
			start_containers "$container"
		fi
		if cli hosts show "demo-$name" >/dev/null 2>&1; then
			say "host demo-$name exists"
		else
			cli hosts add "demo-$name" --address 127.0.0.1 --port "$port" --user "$user" --mode "$mode" \
				--label demo --fingerprint "$fp" >/dev/null
			say "added host demo-$name ($fp)"
		fi
	done

	say "scanning"
	cli scan || true
	if grep -q '"web UI"' "$DEMO/server.log" 2>/dev/null; then
		cat <<EOF

The web UI: $SERVER/
Log in as admin with the password on the admin_password line of
demo-data/init-credentials.txt (not printed here).
EOF
	else
		echo
		echo "This build has no web UI (npm was not found); the CLI works as below."
	fi
	cat <<EOF

The demo is running. Use the CLI with the demo's configuration:

  . demo-data/env          # sets PATH and XDG_CONFIG_HOME for this shell
  provenum hosts list
  provenum hosts packages demo-debian12 | head
  provenum hosts workloads demo-debian13
  provenum hosts workloads demo-docker   # nginx, postgres, php and node in Docker on the Docker host
  provenum journal --host demo-debian13
  provenum feeds           # the Debian tracker is downloaded on the first start (a few minutes)

Stop: make demo-down (keeps the data)   Remove everything: make demo-clean
EOF
	printf 'export PATH="%s:$PATH"\nexport XDG_CONFIG_HOME="%s"\nexport PROVENUM_SERVER="%s"\n' \
		"$ROOT/bin" "$DEMO/config" "$SERVER" >"$DEMO/env"
}

# start_containers runs the CONTAINERS in the Docker host's own dockerd.
start_containers() {
	host=$1
	i=0
	until docker exec "$host" docker info >/dev/null 2>&1; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || die "dockerd did not start in $host: docker exec $host cat /var/log/dockerd.log"
		sleep 1
	done
	echo "$CONTAINERS" | while IFS='|' read -r cname ref digest opts command; do
		repo=${ref%%:*}
		if ! docker exec "$host" docker image inspect "$ref" >/dev/null 2>&1; then
			say "pulling $repo@$digest in $host"
			if ! docker exec "$host" docker pull -q "$repo@$digest" >/dev/null; then
				say "pull failed in $host (no network?): container $cname not started"
				continue
			fi
			docker exec "$host" docker tag "$repo@$digest" "$ref"
		fi
		docker exec "$host" docker rm -f "$cname" >/dev/null 2>&1 || true
		say "starting container $cname ($ref) in $host"
		# shellcheck disable=SC2086 # $opts are docker run options, $command the command's words, or empty
		docker exec "$host" docker run -d --name "$cname" $opts "$ref" $command >/dev/null
	done
}

stop_server() {
	if server_running; then
		pid=$(cat "$DEMO/server.pid")
		say "stopping the server (pid $pid)"
		kill "$pid"
		i=0
		while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 20 ]; do
			i=$((i + 1))
			sleep 0.5
		done
	fi
	rm -f "$DEMO/server.pid"
}

down() {
	stop_server
	echo "$TARGETS" | while IFS='|' read -r name _ _ _; do
		docker rm -f "provenum-demo-$name" >/dev/null 2>&1 && say "removed provenum-demo-$name" || true
	done
}

clean() {
	down
	echo "$TARGETS" | while IFS='|' read -r name _ _ _; do
		docker volume rm "provenum-demo-$name-keys" >/dev/null 2>&1 || true
		docker image rm "provenum-demo-target:$name" >/dev/null 2>&1 || true
	done
	docker volume rm provenum-demo-docker-lib >/dev/null 2>&1 || true
	# A fixed path below the repository, never a variable that could be
	# empty or point elsewhere.
	if [ -d "$ROOT/demo-data" ] && [ -f "$ROOT/go.mod" ]; then
		rm -rf "$ROOT/demo-data"
		say "removed demo-data"
	fi
}

case "${1:-}" in
up) up ;;
down) down ;;
clean) clean ;;
*) die "usage: demo.sh up|down|clean" ;;
esac
