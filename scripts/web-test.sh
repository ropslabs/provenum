#!/bin/sh
# Runs the web UI's tests (type check, then node:test) quietly: one summary
# line when they pass, only the type errors or the failed tests when not.
# Called by `make web-test` from the repository root.
set -u
out=$(cd web && npm test --silent 2>&1)
rc=$?
if [ "$rc" -eq 0 ]; then
	# Without a terminal node:test reports in TAP: "# tests 10".
	tests=$(printf '%s\n' "$out" | sed -n 's/^# tests \([0-9]*\)$/\1/p')
	skipped=$(printf '%s\n' "$out" | sed -n 's/^# skipped \([0-9]*\)$/\1/p')
	echo "web-test: ${tests:-?} passed, ${skipped:-0} skipped"
	exit 0
fi
# Each failed test is a TAP "not ok" line followed by its indented details up
# to "  ...". Without one (a type error, a crash) the whole output is the error.
failing=$(printf '%s\n' "$out" | awk '/^ *not ok /{p=1} p{print} p && /^ *\.\.\.$/{p=0}')
if [ -n "$failing" ]; then
	printf '%s\n' "$failing"
else
	printf '%s\n' "$out"
fi
echo "web-test: failed"
exit "$rc"
