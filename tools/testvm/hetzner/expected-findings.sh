#!/bin/sh
# Expected findings of the M3a snapshot host, independent of Provenum's
# matcher: the installed source packages that a Debian 12 security advisory
# (DSA, or DLA once bookworm is in LTS) fixes in a newer version than the
# installed one. Runs on the snapshot host; reads only dpkg's database and the
# advisory lists of the Debian Security Tracker
# (https://salsa.debian.org/security-tracker-team/security-tracker,
# data/DSA/list and data/DLA/list; format checked on 2026-12-09:
#   [08 Dec 2026] DLA-4975-1 glibc - security update
#   	{CVE-2026-115819 CVE-2026-121758}
#   	[bookworm] - glibc 2.36-9+deb12u15
# ).
#
# Usage: expected-findings.sh DSA.list DLA.list > expected.tsv
# Output (tab-separated, sorted): source, installed source version, advisory,
# fixed version, CVEs (space-separated). Advisories without a CVE (tzdata,
# ca-certificates, …) are left out: Provenum's findings are per CVE.
# Kernel: linux-image-* count as source "linux" with the image version, as
# Debian's signed images carry the linux version.
set -eu

if [ "$#" -ne 2 ] || [ ! -r "$1" ] || [ ! -r "$2" ]; then
	echo "usage: $0 DSA.list DLA.list" >&2
	exit 2
fi

tmp="$(mktemp -d)"
trap 'rm -r -- "$tmp"' EXIT

# Installed source packages, lowest version per source.
dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n' |
	awk -F'\t' '$1 ~ /^ii/ {
		src = $4; ver = $5
		if ($2 ~ /^linux-image-/ && src ~ /^linux-signed-/) { src = "linux"; ver = $3 }
		print src "\t" ver
	}' | sort -u >"$tmp/installed"

# bookworm entries of the advisory lists: source, fixed version, advisory, CVEs.
awk '
	/^\[/ { adv = $4; cves = ""; next }
	/^[ \t]+\{/ { line = $0; gsub(/[{}]/, "", line); gsub(/^[ \t]+/, "", line); cves = line; next }
	/^[ \t]+\[bookworm\] - / {
		if (adv == "" || cves == "") next
		if ($4 ~ /^</) next   # <not-affected>, <unfixed>, …
		print $3 "\t" $4 "\t" adv "\t" cves
	}
' "$1" "$2" >"$tmp/fixes"

# Compare: installed < fixed, with dpkg's version ordering.
while IFS="$(printf '\t')" read -r src fixed adv cves; do
	awk -F'\t' -v s="$src" '$1 == s { print $2 }' "$tmp/installed" | while read -r installed; do
		if dpkg --compare-versions "$installed" lt "$fixed"; then
			printf '%s\t%s\t%s\t%s\t%s\n' "$src" "$installed" "$adv" "$fixed" "$cves"
		fi
	done
done <"$tmp/fixes" | sort -t "$(printf '\t')" -k1,1 -k3,3

echo "running kernel: $(uname -v)" >&2
