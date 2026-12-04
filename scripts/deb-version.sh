#!/bin/sh
# deb-version.sh VERSION: turns `git describe --tags --always --dirty` output
# into a Debian version, which must start with a digit:
#   v0.1.0            -> 0.1.0
#   v0.1.0-3-gabc1234 -> 0.1.0+3.gabc1234
#   abc1234 (no tag)  -> 0.0.0~git<commit count>.abc1234 (sorts below every release)
#   ...-dirty         -> ...+dirty
set -eu
v=${1:?usage: deb-version.sh VERSION}
dirty=
case "$v" in *-dirty) v=${v%-dirty}; dirty=+dirty ;; esac
case "$v" in
v[0-9]*) out=$(printf '%s\n' "${v#v}" | sed -E 's/-([0-9]+)-g([0-9a-f]+)$/+\1.g\2/; s/^([0-9.]+)-((rc|alpha|beta)[0-9.]*)/\1~\2/') ;;
*) out="0.0.0~git$(git rev-list --count HEAD 2>/dev/null || echo 0).$v" ;;
esac
out=$out$dirty
# Debian upstream version without a revision: digits first, then [A-Za-z0-9.+~].
if ! printf '%s\n' "$out" | grep -Eq '^[0-9][A-Za-z0-9.+~]*$'; then
    echo "deb-version.sh: cannot turn '$1' into a Debian version (got '$out')" >&2
    exit 1
fi
printf '%s\n' "$out"
