#!/usr/bin/env bash
# docker-test.sh: tests the Docker image with compose.yaml, as an operator
# runs it (docs/docker.md): start without init, init, a second init, start,
# health check, web login, the public key, a restart and a replaced
# container with the same volumes, both half installations (a database
# without its master key, a master key without its database), mount points
# created with mode 0755 and a volume owned by root. The CLI inside the
# container: before and after `provenum login` (the token read from standard
# input, never an argument or variable), `where`, `hosts confirm-key` after a
# real key change of an sshd container, all again after the container was
# replaced; the token never in the environment, the logs or the image, and
# finally revoked and removed; then, with no admin token left, `tokens
# recover` with the admin password (refused without a terminal and with a
# wrong password) and a login with the new token.
#
# Needs docker with compose and `script` (util-linux) for the terminal init
# requires, and network access for the sshd target (debian:12, apt). Builds nothing: run `make docker` (or `docker compose build`)
# first; IMAGE names another image. Uses its own compose project and port
# and removes its containers and volumes at the end. Secrets (the admin
# password, the token) are never printed: they stay in a 0600 file in a
# temporary directory, which is removed at the end.
set -euo pipefail

IMAGE="${IMAGE:-provenum:local}"
PORT="${PROVENUM_PORT:-18080}"
PROJECT="provenum-test-$$"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
chmod 700 "$WORK"
# A busybox to look into volumes, pinned by digest.
BUSYBOX="busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"
# The sshd target whose host key changes, pinned by digest.
DEBIAN="debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6"
TARGET="${PROJECT}-target"
DOCKER_CLI="docker compose exec provenum provenum"

export PROVENUM_PORT="$PORT"
# compose.yaml plus an override: no feed fetches from the test (the server
# would otherwise download them from their sources at start).
cat >"$WORK/test.yaml" <<'YAML'
services:
  provenum:
    environment:
      PROVENUM_FEEDS_OFFLINE: "true"
YAML
export COMPOSE_PROJECT_NAME="$PROJECT"
export COMPOSE_FILE="$ROOT/compose.yaml:$WORK/test.yaml"
compose() { docker compose "$@"; }

cleanup() {
	docker rm -f "$TARGET" >/dev/null 2>&1 || true
	compose down -v --remove-orphans >/dev/null 2>&1 || true
	for v in "${PROJECT}_spare_data" "${PROJECT}_spare_key" "${PROJECT}_open_data" "${PROJECT}_open_key" "${PROJECT}_root_data" "${PROJECT}_root_key"; do
		docker volume rm "$v" >/dev/null 2>&1 || true
	done
	if [ -n "$WORK" ] && [ -d "$WORK" ]; then
		rm -rf -- "$WORK"
	fi
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

# The image the compose file builds is replaced by IMAGE.
compose_image="$(compose config --images | head -n1)"
if [ "$compose_image" != "$IMAGE" ]; then
	docker tag "$IMAGE" "$compose_image"
fi

# Runs the image with the same restrictions as compose.yaml and the given
# volumes; prints its output, returns its exit status.
run_with() {
	local data="$1" key="$2"
	shift 2
	docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
		-e PROVENUM_FEEDS_OFFLINE=true -v "$data:/var/lib/provenum" -v "$key:/etc/provenum/key" "$IMAGE" "$@" 2>&1
}

# Lists a volume's files with owner and mode (never their contents).
list_volume() {
	docker run --rm -v "$1:/v:ro" "$BUSYBOX" find /v -exec stat -c '%u:%g %a %n' {} + | sort
}

# Hash of a volume's files, compared, never printed.
hash_volume() {
	docker run --rm -v "$1:/v:ro" "$BUSYBOX" sh -c 'find /v -type f | sort | xargs -r sha256sum' | sha256sum
}

wait_healthy() {
	local id status
	id="$(compose ps -q provenum)"
	[ -n "$id" ] || fail "no container"
	for _ in $(seq 1 60); do
		status="$(docker inspect -f '{{.State.Health.Status}}' "$id")"
		if [ "$status" = healthy ]; then
			return 0
		fi
		sleep 1
	done
	docker logs "$id" 2>&1 | tail -n 30
	fail "container not healthy after 60 s: $status"
}

# Logs in to the web UI as admin with the password from init; the session
# cookie goes to $WORK/cookies.
web_login() {
	local code
	code="$(curl -sS -o /dev/null -w '%{http_code}' -c "$WORK/cookies" \
		-H 'Content-Type: application/json' -H 'X-Provenum-Request: 1' \
		--data-binary "@$WORK/login.json" "http://127.0.0.1:$PORT/api/v1/session")"
	[ "$code" = 200 ] || fail "web login: HTTP $code"
}

# The session from an earlier login still works.
session_works() {
	local code
	code="$(curl -sS -o /dev/null -w '%{http_code}' -b "$WORK/cookies" "http://127.0.0.1:$PORT/api/v1/whoami")"
	[ "$code" = 200 ] || fail "session after $1: HTTP $code"
}

# The CLI in the container, as an operator runs it (-T: no terminal here).
pcli() { compose exec -T provenum provenum "$@"; }

# The fingerprint of the target's ED25519 host key, read on the target itself.
target_fp() {
	docker exec "$TARGET" ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}'
}

key_status() {
	pcli hosts show web-01 | sed -n 's/^  "key_status": "\(.*\)",$/\1/p'
}

# Gives the target new host keys, lets a scan find the change, and confirms
# the new key with the CLI, as the web UI tells an operator to.
key_change_and_confirm() {
	local old new out code
	old="$(target_fp)"
	docker exec "$TARGET" sh -c 'rm -f /etc/ssh/ssh_host_* && ssh-keygen -A >/dev/null && kill -HUP "$(cat /run/sshd.pid)"'
	new="$(target_fp)"
	[ -n "$new" ] && [ "$new" != "$old" ] || fail "the target's key did not change"
	for _ in $(seq 1 20); do # sshd restarts on SIGHUP
		pcli scan web-01 >/dev/null 2>&1 || true
		[ "$(key_status)" = host_key_mismatch ] && break
		sleep 1
	done
	[ "$(key_status)" = host_key_mismatch ] || fail "$1: key change not detected: $(key_status)"
	# What the server says to do names the command as the web UI shows it.
	out="$(pcli scan web-01 2>&1 || true)"
	grep -qF "\`$DOCKER_CLI hosts confirm-key web-01\`" <<<"$out" || fail "$1: skip reason without the Docker command: $out"
	code="$(curl -sS -o "$WORK/hostsetup.json" -w '%{http_code}' -b "$WORK/cookies" "http://127.0.0.1:$PORT/api/v1/host-setup")"
	[ "$code" = 200 ] || fail "$1: host-setup: HTTP $code"
	grep -qF "\"cli_command\":\"$DOCKER_CLI\"" "$WORK/hostsetup.json" || fail "$1: host-setup names no Docker command"
	out="$(pcli hosts confirm-key web-01 --fingerprint "$new")"
	grep -qF "Host key confirmed: $new" <<<"$out" || fail "$1: confirm-key: $out"
	[ "$(key_status)" = confirmed ] || fail "$1: key not confirmed: $(key_status)"
}

# The CLI works with the stored login: whoami, where, confirm-key.
cli_works() {
	local out
	out="$(pcli whoami)" || fail "$1: whoami"
	grep -qF "admin (token bootstrap)" <<<"$out" || fail "$1: whoami: $out"
	grep -qF "at http://127.0.0.1:8080" <<<"$out" || fail "$1: whoami: $out"
	pcli where openssl >/dev/null || fail "$1: where openssl"
	key_change_and_confirm "$1"
}

step "start without init: refused, with the init command"
compose create provenum >/dev/null 2>&1 # creates the volumes from the image's mount points
data="${PROJECT}_data"
key="${PROJECT}_key"
if out="$(compose run --rm -T provenum server 2>&1)"; then
	fail "server started without init"
fi
grep -qF 'docker compose run --rm provenum init' <<<"$out" || fail "no init command in: $out"
list_volume "$data"
list_volume "$key"
[ "$(list_volume "$data" | wc -l)" = 1 ] || fail "start without init wrote into the data volume"
[ "$(list_volume "$key" | wc -l)" = 1 ] || fail "start without init wrote into the key volume"
list_volume "$data" | grep -qx '65532:65532 700 /v' || fail "data volume not nonroot 0700"
list_volume "$key" | grep -qx '65532:65532 700 /v' || fail "key volume not nonroot 0700"

step "init without a terminal: refused before anything is written"
if out="$(compose run --rm -T provenum init 2>&1)"; then
	fail "init ran without a terminal"
fi
grep -qF 'not one' <<<"$out" || fail "unexpected: $out"
[ "$(list_volume "$data" | wc -l)" = 1 ] || fail "refused init wrote into the data volume"

step "init on a terminal"
script -qec "docker compose run --rm provenum init" "$WORK/init.out" >/dev/null
tr -d '\r' <"$WORK/init.out" >"$WORK/init.txt"
password="$(sed -n 's/^  Admin password:  //p' "$WORK/init.txt")"
[ -n "$password" ] || fail "init showed no admin password"
grep -q '^  Admin token:     pvn_usr_' "$WORK/init.txt" || fail "init showed no token"
authorized="$(grep -m1 '^  restrict,command=' "$WORK/init.txt" | sed 's/^  //')"
[ -n "$authorized" ] || fail "init showed no public key"
grep -qF 'stored nowhere in clear' "$WORK/init.txt" || fail "init did not say the secrets are stored nowhere"
list_volume "${PROJECT}_cli" | grep -qx '65532:65532 700 /v' || fail "cli volume not nonroot 0700"
[ "$(list_volume "${PROJECT}_cli" | wc -l)" = 1 ] || fail "init wrote into the cli volume"
printf '{"name":"admin","password":"%s"}' "$password" >"$WORK/login.json"
# The password alone in a 0600 file, typed into `tokens recover` below.
(umask 077 && printf '%s\n' "$password" >"$WORK/password")
unset password
# The token alone in a 0600 file, for `provenum login < FILE`.
(umask 077 && sed -n 's/^  Admin token:     //p' "$WORK/init.txt" >"$WORK/token")
grep -qF 'for the web UI: log in as admin' "$WORK/init.txt" || fail "init does not say the password is for the web UI"
grep -qF "for the CLI: run \`$DOCKER_CLI login\` and paste it" "$WORK/init.txt" || fail "init does not say how the CLI logs in"
grep -qF 'write both down now' "$WORK/init.txt" || fail "init does not say to write both down"
# No token or credentials file anywhere: the root file system is read-only,
# and the volumes hold only the database and the key.
list_volume "$data"
list_volume "$key"
list_volume "$key" | grep -qx '65532:65532 600 /v/master.key' || fail "master key not 0600 nonroot"
[ "$(list_volume "$key" | wc -l)" = 2 ] || fail "unexpected files in the key volume"
if list_volume "$data" | grep -vE ' /v$| /v/provenum\.db(-wal|-shm)?$'; then
	fail "unexpected files in the data volume (above)"
fi

step "second init: refused, nothing changed"
before="$(hash_volume "$data") $(hash_volume "$key")"
if script -qec "docker compose run --rm provenum init" "$WORK/init2.out" >/dev/null; then
	fail "second init succeeded"
fi
grep -qF 'already initialised' "$WORK/init2.out" || fail "second init: $(tr -d '\r' <"$WORK/init2.out")"
after="$(hash_volume "$data") $(hash_volume "$key")"
[ "$before" = "$after" ] || fail "second init changed a volume"

step "start, health check, web login, public key"
compose up -d >/dev/null
wait_healthy
curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null
web_login
session_works "login"
[ "$(compose exec -T provenum provenum ssh-key --authorized-keys)" = "$authorized" ] || fail "ssh-key differs from init"
logs="$(compose logs provenum 2>&1)"
grep -q 'msg="web UI"' <<<"$logs" || fail "web UI not embedded"
if grep -qF "$(sed -n 's/^  Admin token:     //p' "$WORK/init.txt")" <<<"$logs"; then
	fail "token in the server log"
fi

step "CLI before login: refused with the way to log in"
if out="$(pcli where openssl 2>&1)"; then
	fail "the CLI worked without a login"
fi
grep -qF 'provenum login' <<<"$out" || fail "unexpected: $out"

step "sshd target on the compose network (web-01)"
docker run -d --name "$TARGET" --network "${PROJECT}_default" --network-alias web-01 "$DEBIAN" sh -c \
	'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server >/dev/null && mkdir -p /run/sshd && exec /usr/sbin/sshd -D -e' >/dev/null
for _ in $(seq 1 120); do
	[ -n "$(docker exec "$TARGET" sh -c 'cat /run/sshd.pid 2>/dev/null')" ] && break
	sleep 1
done
fp="$(target_fp)"
[ -n "$fp" ] || fail "the sshd target did not start"

step "CLI login (once, the token on standard input), whoami, where, hosts add, confirm-key after a key change"
out="$(pcli login <"$WORK/token")" || fail "login: $out"
grep -qF "Logged in to http://127.0.0.1:8080 as admin (token bootstrap)" <<<"$out" || fail "login: $out"
grep -qF "/var/lib/provenum-cli/provenum/cli.yaml (0600)" <<<"$out" || fail "login stored elsewhere: $out"
list_volume "${PROJECT}_cli"
list_volume "${PROJECT}_cli" | grep -qx '65532:65532 600 /v/provenum/cli.yaml' || fail "cli.yaml not 0600 nonroot"
out="$(pcli hosts add web-01 --fingerprint "$fp")"
grep -qF "Host key confirmed: $fp" <<<"$out" || fail "hosts add: $out"
cli_works "login"
# The token is nowhere but the cli volume: not in the environment, the
# command line, the image or the logs; the root file system stays read-only.
token="$(cat "$WORK/token")"
id="$(compose ps -q provenum)"
[ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$id")" = true ] || fail "root file system not read-only"
if docker inspect "$id" | grep -qF "$token"; then fail "token in the container's configuration"; fi
if docker image inspect "$IMAGE" | grep -qF "$token"; then fail "token in the image"; fi
if compose logs provenum 2>&1 | grep -qF "$token"; then fail "token in the server log"; fi
unset token

step "restart: data, key and session kept"
compose restart provenum >/dev/null
wait_healthy
session_works "restart"
[ "$(compose exec -T provenum provenum ssh-key --authorized-keys)" = "$authorized" ] || fail "ssh-key changed on restart"

step "container replaced with the same volumes (as an image update)"
docker network disconnect "${PROJECT}_default" "$TARGET" # compose down removes the network
compose down >/dev/null
compose up -d --force-recreate >/dev/null
wait_healthy
session_works "a replaced container"
web_login
[ "$(compose exec -T provenum provenum ssh-key --authorized-keys)" = "$authorized" ] || fail "ssh-key changed with the container"
docker network connect --alias web-01 "${PROJECT}_default" "$TARGET"
cli_works "a replaced container"

step "token revoked on the server and removed from the cli volume (docs/docker.md)"
mine="$(pcli tokens list | awk '$1 == "*" {print $2}')"
[ -n "$mine" ] || fail "tokens list marks no own token"
out="$(pcli tokens revoke "$mine")"
grep -qF "It was the token this CLI uses" <<<"$out" || fail "revoke: $out"
if pcli whoami >/dev/null 2>&1; then fail "the revoked token still works"; fi
docker run --rm -v "${PROJECT}_cli:/v" "$BUSYBOX" rm -f /v/provenum/cli.yaml
if out="$(pcli whoami 2>&1)"; then fail "the CLI works without cli.yaml"; fi
grep -qF 'no API token' <<<"$out" || fail "unexpected: $out"

step "no admin token left: tokens recover with the admin password, while the server runs (docs/docker.md)"
if out="$(pcli tokens recover 2>&1)"; then fail "tokens recover ran without a terminal"; fi
grep -qF 'is not one' <<<"$out" || fail "recover without a terminal: $out"
# On a terminal (script): the password is typed after the prompt, from a 0600
# file, and never echoed. The output holds the token: it stays in $WORK.
recover() {
	{
		sleep 3
		cat "$1"
		sleep 3
	} | script -qe --echo never -c "docker compose exec provenum provenum tokens recover" "$WORK/recover.out" >/dev/null
}
printf 'not the admin password\n' >"$WORK/wrong"
if recover "$WORK/wrong"; then fail "tokens recover accepted a wrong password"; fi
grep -qF 'wrong password: no token created' "$WORK/recover.out" || fail "wrong password: $(tr -d '\r' <"$WORK/recover.out")"
recover "$WORK/password" || fail "tokens recover: $(tr -d '\r' <"$WORK/recover.out" | grep -v 'Admin token')"
tr -d '\r' <"$WORK/recover.out" >"$WORK/recover.txt"
rm -f -- "$WORK/recover.out"
if grep -qF -f "$WORK/password" "$WORK/recover.txt"; then fail "the password was echoed"; fi
grep -qF "\`$DOCKER_CLI login\` and paste it" "$WORK/recover.txt" || fail "recover does not say how to log in"
grep -qF "\`$DOCKER_CLI tokens revoke ID\`" "$WORK/recover.txt" || fail "recover does not point to tokens revoke"
(umask 077 && sed -n 's/^  Admin token:     //p' "$WORK/recover.txt" >"$WORK/token")
rm -f -- "$WORK/recover.txt"
grep -q '^pvn_usr_' "$WORK/token" || fail "tokens recover showed no token"
out="$(pcli login <"$WORK/token")" || fail "login with the recovered token: $out"
grep -qF "as admin (token recovered), user token, scopes admin, plan, read" <<<"$out" || fail "login: $out"
# Exactly the revoked init token and the recovered one: the wrong password
# created none.
out="$(pcli tokens list)"
[ "$(grep -c ' active$\| revoked ' <<<"$out")" = 2 ] || fail "tokens list: $out"
grep -qE '^\* .* recovered .* active$' <<<"$out" || fail "recovered token not active or not the CLI's: $out"
grep -qE ' bootstrap .* revoked ' <<<"$out" || fail "init token not revoked: $out"
if compose logs provenum 2>&1 | grep -qF -f "$WORK/token"; then fail "recovered token in the server log"; fi
compose stop >/dev/null

step "database without its master key: refused, no key made"
docker volume create "${PROJECT}_spare_key" >/dev/null
# An empty volume as Docker makes it from the image's mount point.
run_with "$data" "${PROJECT}_spare_key" version >/dev/null
if out="$(run_with "$data" "${PROJECT}_spare_key" server)"; then
	fail "server started without its master key"
fi
grep -qF 'is missing' <<<"$out" || fail "unexpected: $out"
if out="$(run_with "$data" "${PROJECT}_spare_key" init --terminal-only=false --credentials-file /etc/provenum/key/c.txt)"; then
	fail "init ran on a database without its key"
fi
grep -qF 'already initialised' <<<"$out" || fail "unexpected: $out"
[ "$(list_volume "${PROJECT}_spare_key" | wc -l)" = 1 ] || fail "a master key or file was written"

step "master key without its database: refused, key unchanged"
docker volume create "${PROJECT}_spare_data" >/dev/null
before="$(hash_volume "$key")"
if out="$(run_with "${PROJECT}_spare_data" "$key" server)"; then
	fail "server started without its database"
fi
grep -qF 'no initialised database' <<<"$out" || fail "unexpected: $out"
if out="$(run_with "${PROJECT}_spare_data" "$key" init --terminal-only=false --credentials-file /etc/provenum/key/c.txt)"; then
	fail "init ran over an existing master key"
fi
grep -qF 'already exists' <<<"$out" || fail "unexpected: $out"
[ "$(hash_volume "$key")" = "$before" ] || fail "the master key volume changed"
[ "$(list_volume "${PROJECT}_spare_data" | wc -l)" = 1 ] || fail "a database was created next to a key without one"

# The next two steps mount with nocopy: without it Docker gives an empty
# volume the owner and mode of the image's mount point at every mount, and
# Provenum's own handling would not be tested. nocopy behaves as a bind
# mount or another runtime does.
opts=(--rm --read-only --cap-drop ALL --security-opt no-new-privileges:true -e PROVENUM_FEEDS_OFFLINE=true)

step "mount points with mode 0755 (bind mounts, other runtimes): init closes them to 0700"
for v in open_data open_key; do
	docker volume create "${PROJECT}_$v" >/dev/null
	docker run --rm -v "${PROJECT}_$v:/v:nocopy" "$BUSYBOX" sh -c 'chown 65532:65532 /v && chmod 755 /v'
done
list_volume "${PROJECT}_open_data" | grep -qx '65532:65532 755 /v' || fail "setup: data volume not 0755"
script -qec "docker run -it ${opts[*]} -v ${PROJECT}_open_data:/var/lib/provenum:nocopy -v ${PROJECT}_open_key:/etc/provenum/key:nocopy $IMAGE init" "$WORK/init3.out" >/dev/null ||
	fail "init on 0755 mount points: $(tr -d '\r' <"$WORK/init3.out" | grep -v 'Admin' | tail -n 5)"
rm -f -- "$WORK/init3.out"
list_volume "${PROJECT}_open_data" | grep -qx '65532:65532 700 /v' || fail "data volume not closed to 0700"
list_volume "${PROJECT}_open_key" | grep -qx '65532:65532 700 /v' || fail "key volume not closed to 0700"
docker run "${opts[@]}" -v "${PROJECT}_open_data:/var/lib/provenum:nocopy" -v "${PROJECT}_open_key:/etc/provenum/key:nocopy" "$IMAGE" ssh-key --authorized-keys |
	grep -q '^restrict,command=' || fail "ssh-key after init on 0755 mount points"

step "a volume owned by root: init refuses with the reason"
docker volume create "${PROJECT}_root_data" >/dev/null
docker volume create "${PROJECT}_root_key" >/dev/null
docker run --rm -v "${PROJECT}_root_key:/v:nocopy" "$BUSYBOX" sh -c 'chown 65532:65532 /v && chmod 700 /v'
if out="$(docker run "${opts[@]}" -v "${PROJECT}_root_data:/var/lib/provenum:nocopy" -v "${PROJECT}_root_key:/etc/provenum/key:nocopy" "$IMAGE" \
	init --terminal-only=false --credentials-file /etc/provenum/key/c.txt 2>&1)"; then
	fail "init ran on a volume owned by root"
fi
grep -qF 'must belong to user 65532' <<<"$out" || fail "unexpected: $out"
[ "$(list_volume "${PROJECT}_root_key" | wc -l)" = 1 ] || fail "init wrote into the key volume although the data volume is not writable"

step "the original volumes still start"
compose up -d >/dev/null
wait_healthy
session_works "the half installations"

printf '\nOK: docker image test passed\n'
