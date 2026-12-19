#!/bin/bash
# Paired A/B of the nat46 single-pass binding on the same module.
# Toggling within one build cancels the session drift that makes
# block-ordered comparisons unreliable (see docs/BENCHMARKS.md).
#
# ROUTER=router URL='http://speedtest.example:8080/download?size=2000000000' \
# MAPDEV=map-wan6_4 UNDERLAY=eth1.101 STREAMS=8 DUR=12 PAIRS=6 ./bench-paired.sh label
#
# Guarantees: bind/unbind writes check their exit code (with the robustness
# kernel fix a failed bind errors); a failed bind aborts the run instead of
# silently benchmarking the wrong state. A trap always unbinds at the end --
# the binding is never left ON by this script. Output per run is the full
# parse-core-s.py report: mean wire Mbps and core-s/GB (wire + payload est.).
# DRY_RUN=1 prints the plan without touching the router/network.
set -u
ROUTER=${ROUTER:-router}
URL=${URL:-}
MAPDEV=${MAPDEV:-map-wan6_4}
UNDERLAY=${UNDERLAY:-eth1.101}
IFACE=${IFACE:-eth1}
STREAMS=${STREAMS:-8}
DUR=${DUR:-12}
PAIRS=${PAIRS:-6}
LABEL=${1:-paired}
WORK=${WORK:-/tmp/nat46-paired}
DRY_RUN=${DRY_RUN:-0}
HERE=$(cd "$(dirname "$0")" && pwd)
SAMP="$HERE/sampler-v2.sh"
PARSER="$HERE/parse-core-s.py"

failures=0
sampler_pid=""
STARTED=0   # becomes 1 once we start touching the router binding

# Preserve the original exit code: rc=$? first, cleanup second, exit rc.
# INT/TERM map to 130/143 via `exit`, which then runs this EXIT cleanup.
cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	[ -n "$sampler_pid" ] && { ssh "$ROUTER" 'touch /tmp/sam.stop' >/dev/null 2>&1 || true; wait "$sampler_pid" 2>/dev/null || true; }
	if [ "$STARTED" = 1 ]; then
		if [ "$DRY_RUN" = 1 ]; then
			echo "DRY: final unbind nowan $MAPDEV"
		elif ssh "$ROUTER" "echo 'nowan $MAPDEV' > /proc/net/nat46/control" >/dev/null 2>&1; then
			echo "cleanup: unbound $MAPDEV"
		else
			echo "WARNING: final unbind of $MAPDEV failed (binding may still be ON)" >&2
			[ "$rc" = 0 ] && rc=1
		fi
	fi
	[ "$failures" != 0 ] && [ "$rc" = 0 ] && rc=1
	exit "$rc"
}
# Installed AFTER preflight (below), so local usage errors exit 2 without
# any ssh to the router.

bind() {
	if [ "$DRY_RUN" = 1 ]; then echo "DRY: bind wan $MAPDEV $UNDERLAY"; return 0; fi
	if ssh "$ROUTER" "echo 'wan $MAPDEV $UNDERLAY' > /proc/net/nat46/control" >/dev/null 2>&1; then
		echo "bind: wan $MAPDEV $UNDERLAY OK"
		return 0
	fi
	echo "ERROR: bind wan $MAPDEV $UNDERLAY failed" >&2
	return 1
}
unbind() {
	if [ "$DRY_RUN" = 1 ]; then echo "DRY: unbind nowan $MAPDEV"; return 0; fi
	if ssh "$ROUTER" "echo 'nowan $MAPDEV' > /proc/net/nat46/control" >/dev/null 2>&1; then
		echo "unbind: nowan $MAPDEV OK"
		return 0
	fi
	echo "ERROR: unbind nowan $MAPDEV failed" >&2
	return 1
}

run() { # $1 tag ; $2 expected state label (on|off) for reporting
	local tag=$1 state=$2 sp rc=0 s curl_rc
	[ "$DRY_RUN" = 1 ] && { echo "DRY: run $tag state=$state streams=$STREAMS dur=${DUR}s url=$URL"; return 0; }
	ssh "$ROUTER" "rm -f /tmp/sam.stop; IFACE=$IFACE sh -s" < "$SAMP" > "$WORK/$tag.sam" 2>/dev/null &
	sp=$!; sampler_pid=$sp
	sleep 2
	local pids=""
	for s in $(seq 1 "$STREAMS"); do
		curl -4 -L -s -o /dev/null --max-time "$((DUR + 10))" "$URL" &
		pids="$pids $!"
	done
	for p in $pids; do wait "$p" || rc=1; done
	ssh "$ROUTER" 'touch /tmp/sam.stop' >/dev/null 2>&1 || true
	wait "$sp" 2>/dev/null; sampler_pid=""
	if [ "$rc" != 0 ]; then echo "ERROR: curl failed during $tag" >&2; failures=1; return 1; fi
	if python3 "$PARSER" "$WORK/$tag.sam" > "$WORK/$tag.txt" 2>"$WORK/$tag.err"; then
		echo "$tag (state=$state):"
		sed 's/^/  /' "$WORK/$tag.txt"
	else
		echo "ERROR: parse failed for $tag: $(cat "$WORK/$tag.err")" >&2
		failures=1; return 1
	fi
}

# --- preflight (before trap: usage errors must exit 2 untouched) ----------
for _v in PAIRS STREAMS DUR; do
	eval "_val=\$$_v"
	case "$_val" in ''|*[!0-9]*) echo "ERROR: $_v must be a positive integer (got '$_val')" >&2; exit 2 ;; esac
	[ "$_val" -ge 1 ] || { echo "ERROR: $_v must be >= 1" >&2; exit 2; }
done
# URL is required (and validated) also in DRY_RUN=1, so a dry run checks
# exactly the same inputs a real run would use; URL="" exits 2 either way.
[ -n "$URL" ] || { echo "ERROR: set URL to a fixed-size HTTP download" >&2; exit 2; }
case "$URL" in http://*|https://*) ;; *) echo "ERROR: URL must start with http:// or https:// (got '$URL')" >&2; exit 2 ;; esac
[ -f "$SAMP" ] || { echo "ERROR: sampler missing: $SAMP" >&2; exit 2; }
[ -f "$PARSER" ] || { echo "ERROR: parser missing: $PARSER" >&2; exit 2; }
if [ "$DRY_RUN" != 1 ]; then
	command -v curl >/dev/null || { echo "ERROR: curl missing" >&2; exit 2; }
	command -v python3 >/dev/null || { echo "ERROR: python3 missing" >&2; exit 2; }
	mkdir -p "$WORK" || exit 2
fi

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
STARTED=1

# Warmup in the OFF state, explicitly (previous runs may have left it ON).
unbind || failures=1
echo "warmup (off)"; run "$LABEL-w" off || true
for p in $(seq 1 "$PAIRS"); do
	if [ $((p % 2)) = 1 ]; then
		bind || { echo "ERROR: aborting, ON state not established" >&2; failures=1; break; }
		run "$LABEL-p$p-on" on || true
		unbind || failures=1
		run "$LABEL-p$p-off" off || true
	else
		unbind || failures=1
		run "$LABEL-p$p-off" off || true
		bind || { echo "ERROR: aborting, ON state not established" >&2; failures=1; break; }
		run "$LABEL-p$p-on" on || true
	fi
done

# Explicit final unbind (trap also covers INT/TERM); do not leave ON.
unbind || failures=1
echo "done: failures=$failures (final state: unbound)"
trap - EXIT INT TERM
exit "$failures"
