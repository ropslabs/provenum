#!/bin/bash
# Search latency at loadgen scale (M4 step 2 acceptance): N requests per
# query against GET /api/v1/where, p50/p95/max of curl's time_total, plus
# the server's VmRSS/VmHWM. Token from ~/.auth.header (mode 0600).
set -euo pipefail
N=${N:-30}
URL=https://10.42.1.10:8443/api/v1/where
queries=(
	"package|q=openssl"
	"package|q=libc6"
	"package|q=nginx"
	"version|q=openssl&version=3.0.15"
	"version|q=libc6&version=2.36-9%2Bdeb12u7"
	"range|q=openssl&version=%3C3.0.16"
	"range|q=php&version=%3E%3D8.2%2C%3C8.3"
	"image|q=nginx%3A1.27"
	"image|q=postgres%3A*"
	"image|q=registry.example.org%2Fapp%2Fapi%3A2.3"
	"cve|q=CVE-2023-44487"
	"cve|q=CVE-2026-111497"
	"cve|q=CVE-2026-115819"
)
printf '%-8s %-45s %8s %8s %8s %6s\n' KIND QUERY p50_ms p95_ms max_ms bytes
for e in "${queries[@]}"; do
	kind=${e%%|*}
	q=${e#*|}
	ts=()
	size=0
	for _ in $(seq 1 "$N"); do
		read -r t s code < <(curl -s -o /dev/null -w '%{time_total} %{size_download} %{http_code}\n' \
			--cacert /etc/provenum/ca.pem -H @"$HOME/.auth.header" "$URL?$q")
		if [ "$code" != 200 ]; then echo "HTTP $code for $q" >&2; exit 1; fi
		ts+=("$t")
		size=$s
	done
	printf '%s\n' "${ts[@]}" | sort -n | awk -v kind="$kind" -v q="$q" -v size="$size" '
		{ a[NR] = $1 * 1000 }
		END { p50 = a[int((NR + 1) * 0.5)]; i = int(NR * 0.95 + 0.999); if (i > NR) i = NR
		      printf "%-8s %-45s %8.0f %8.0f %8.0f %6d\n", kind, q, p50, a[i], a[NR], size }'
done
grep -E '^Vm(RSS|HWM)' "/proc/$(pidof provenum)/status"
