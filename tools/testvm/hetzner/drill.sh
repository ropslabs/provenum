# Emergency drill timing (M4 step 2 acceptance). Source it: . ~/drill.sh
# mark T0|T1|note   writes a UTC timestamp line to ~/drill.log
# d CMD...          runs a provenum command, logs start, duration in ms, exit code
#                   and the command (never its output) to ~/drill.log
mark() { printf '%s  MARK %s\n' "$(date -u +%H:%M:%S.%3N)" "$*" | tee -a ~/drill.log; }
d() {
	local s e rc
	s=$(date +%s%3N)
	"$@"
	rc=$?
	e=$(date +%s%3N)
	printf '%s  %6d ms  rc=%d  %s\n' "$(date -u -d @"${s%???}" +%H:%M:%S)" "$((e - s))" "$rc" "$*" >> ~/drill.log
	return "$rc"
}
