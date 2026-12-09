#!/usr/bin/env bash
# Download real Debian 12 (bookworm, amd64) Packages indices for
# `tools/loadgen -packages-old/-packages-new`: the old ones from
# snapshot.debian.org at a fixed date (what hosts have installed), the
# current ones from deb.debian.org and security.debian.org (what apt offers).
# Only public archive metadata; nothing on this machine is changed outside
# ./bin/loadgen-data. Needs curl and xz.
#
# Usage: scripts/loadgen-packages.sh [YYYYMMDD]   (default 20260601)
# Then:  loadgen -packages-old bin/loadgen-data/old-main,bin/loadgen-data/old-security \
#                -packages-new bin/loadgen-data/new-main,bin/loadgen-data/new-security …
set -euo pipefail

DATE="${1:-20260601}"
if ! [[ "$DATE" =~ ^[0-9]{8}$ ]]; then
	echo "date must be YYYYMMDD" >&2
	exit 2
fi
DIR="bin/loadgen-data"
mkdir -p "$DIR"

fetch() { # name url
	local tmp="$DIR/$1.xz.tmp"
	curl -sSfL --retry 3 --max-time 600 -o "$tmp" "$2"
	xz -dc "$tmp" >"$DIR/$1.tmp"
	mv "$DIR/$1.tmp" "$DIR/$1"
	rm -f "$tmp"
	echo "$DIR/$1: $(grep -c '^Package:' "$DIR/$1") packages ($2)"
}

SNAP="https://snapshot.debian.org/archive"
fetch old-main "$SNAP/debian/${DATE}T000000Z/dists/bookworm/main/binary-amd64/Packages.xz"
fetch old-security "$SNAP/debian-security/${DATE}T000000Z/dists/bookworm-security/main/binary-amd64/Packages.xz"
fetch new-main "https://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.xz"
fetch new-security "https://security.debian.org/debian-security/dists/bookworm-security/main/binary-amd64/Packages.xz"
