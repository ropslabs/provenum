#!/usr/bin/env bash
# Benchmark `provenum collect` with N running containers (default 50),
# half debian:12-slim, half ubuntu:24.04, so containerpkgs reads real dpkg
# databases. All containers carry the label provenum.bench=1 and are removed
# on exit, including on Ctrl-C or errors.
#
# Usage: sudo scripts/bench-containers.sh [N] [KEEP.json]   (root for a complete run)
# With KEEP.json the snapshot is kept for analysis (contains host data; do not commit).
# Roadmap M1 acceptance: runtime < 5 s with 50 containers.
set -euo pipefail

N="${1:-50}"
KEEP="${2:-}"
LABEL="provenum.bench=1"
BIN="${PROVENUM_BIN:-./bin/provenum}"
OUT="$(mktemp -t provenum-bench.XXXXXX.json)"

cleanup() {
	local ids
	ids="$(docker ps -aq --filter "label=${LABEL}")"
	if [[ -n "${ids}" ]]; then
		echo "removing $(wc -w <<<"${ids}") benchmark containers" >&2
		# shellcheck disable=SC2086 # word splitting of IDs is intended
		docker rm -f ${ids} >/dev/null
	fi
	rm -f "${OUT}"
}
trap cleanup EXIT INT TERM

[[ -x "${BIN}" ]] || { echo "build first: make build" >&2; exit 1; }
cleanup # leftovers from an aborted earlier run

echo "starting ${N} containers..." >&2
for i in $(seq 1 "${N}"); do
	if (( i % 2 )); then image=debian:12-slim; else image=ubuntu:24.04; fi
	docker run -d --label "${LABEL}" --name "provenum-bench-${i}" "${image}" sleep infinity >/dev/null
done

TIMEFORMAT='provenum collect: %R s wall, %U s user, %S s sys'
time "${BIN}" collect --pretty >"${OUT}"

echo "containers in snapshot: $(grep -c '"runtime": "docker"' "${OUT}")" >&2
echo "container inventories ok: $(grep -A1 '"inventory": {' "${OUT}" | grep -c '"status": "ok"')" >&2
echo "container process groups: $(grep -c '"kind": "container"' "${OUT}")" >&2
echo "peak RSS of collect: $(grep -o '"max_rss_kb": [0-9]*' "${OUT}" | grep -o '[0-9]*$') KiB" >&2
echo "collector status:" >&2
awk '/^  "collectors": \[/{on=1; next} on && /^  \]/{exit} on' "${OUT}" |
	grep -E '^      "(name|status|error)"' | sed 's/^ *//; s/[",]//g' |
	awk '/^name:/{if (line) print line; line=$2; next} {sub(/^[a-z]+: /, ""); line=line"  "$0} END{print line}' >&2

if [[ -n "${KEEP}" ]]; then
	cp "${OUT}" "${KEEP}"
	echo "snapshot kept in ${KEEP}" >&2
fi
