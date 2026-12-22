#!/bin/bash
# A/B benchmark rig (run from the workstation, not from the router).
# Usage: ROUTER=router OUT=./bench-results ./bench.sh
# Needs ssh access to the router and curl. Point the endpoints at your own
# servers if Cloudflare/OVH rate-limit you; keep the same endpoints for A/B.
#
# Fixed vs. the legacy version: transferred bytes are measured per-stream
# from curl's own counters (no hard-coded upload byte count), durations are
# measured locally around the transfer loop (no cross-clock subtraction
# against router timestamps; the router sampler only feeds parse-core-s.py
# with its own inter-sample deltas), and the sampler is stopped via its
# /tmp/sam.stop flag with its exit checked instead of a blind kill.
# Download windows also report core-s/GB (wire RX on $IFACE, via
# sampler-v2.sh + parse-core-s.py). Upload windows report the measured
# uploaded bytes and local Mbps; pass them through the TX counters if you
# need upload CPU cost.
#
# Config: ROUTER OUT IFACE STREAMS_DOWN STREAMS_UP DUR_DOWN UP_SIZE
#         DOWN_URL_TEMPLATE (contains %s for the 10Mb.dat-style file) UP_URL
# DRY_RUN=1 prints the plan without touching router/network.
set -u
ROUTER="${ROUTER:-router}"
OUT="${OUT:-$PWD/bench-results}"
IFACE="${IFACE:-eth1}"
STREAMS_DOWN="${STREAMS_DOWN:-4}"
STREAMS_UP="${STREAMS_UP:-2}"
DUR_DOWN="${DUR_DOWN:-15}"
UP_SIZE="${UP_SIZE:-200M}"
DOWN_URL="${DOWN_URL:-https://proof.ovh.net/files/10Mb.dat}"
UP_URL="${UP_URL:-https://speed.cloudflare.com/__up}"
CONNECT_TIMEOUT="${CONNECT_TIMEOUT:-10}"
DOWN_MAX_TIME="${DOWN_MAX_TIME:-}"   # default derived after DUR_DOWN validation (below)
UP_MAX_TIME="${UP_MAX_TIME:-300}"                      # per curl invocation
DRY_RUN="${DRY_RUN:-0}"
HERE="$(cd "$(dirname "$0")" && pwd)"
SAMP="$HERE/sampler-v2.sh"
PARSER="$HERE/parse-core-s.py"

failures=0
sampler_pid=""
stop_sampler() {
	[ -n "$sampler_pid" ] || return 0
	if [ "$DRY_RUN" != 1 ]; then ssh -o ConnectTimeout=5 "$ROUTER" 'touch /tmp/sam.stop' >/dev/null 2>&1 || true; fi
	if wait "$sampler_pid" 2>/dev/null; then :; else
		echo "WARNING: sampler ssh exited non-zero" >&2; failures=1
	fi
	sampler_pid=""
}
# Preserve the original exit code (preflight exit 2 must stay 2):
# rc=$? first, cleanup second, exit rc. INT/TERM -> 130/143 via exit.
cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	stop_sampler
	[ "$failures" != 0 ] && [ "$rc" = 0 ] && rc=1
	exit "$rc"
}
# Trap installed after preflight (below).

now_ns() { python3 -c 'import time; print(time.monotonic_ns())' 2>/dev/null || date +%s%N; }

start_sampler() { # $1 outfile
	if [ "$DRY_RUN" = 1 ]; then echo "DRY: start sampler on $ROUTER iface=$IFACE -> $1"; return 0; fi
	ssh -o ConnectTimeout=5 "$ROUTER" "rm -f /tmp/sam.stop; IFACE=$IFACE sh -s" < "$SAMP" > "$1" 2>/dev/null &
	sampler_pid=$!
	sleep 2
}

run_window() { # $1 label $2 ip-flag(-4|-6) $3 mode(down|up)
	local label=$1 flag=$2 mode=$3
	echo "=== $label flag=$flag mode=$mode ==="
	start_sampler "$OUT/sample-$label.txt"
	local t0 t1 rc=0
	t0=$(now_ns)
	: > "$OUT/sizes-$label.txt"
	if [ "$mode" = down ]; then
		local deadline=$(( $(date +%s) + DUR_DOWN ))
		while :; do
			local pids=""
			for i in $(seq 1 "$STREAMS_DOWN"); do
				if [ "$DRY_RUN" = 1 ]; then echo "DRY: curl $flag --connect-timeout=$CONNECT_TIMEOUT --max-time=$DOWN_MAX_TIME -o /dev/null -w size_download $DOWN_URL";
				else curl "$flag" -s --connect-timeout "$CONNECT_TIMEOUT" --max-time "$DOWN_MAX_TIME" -o /dev/null -w "%{size_download}\n" "$DOWN_URL" >> "$OUT/sizes-$label.txt" & pids="$pids $!"; fi
			done
			for p in $pids; do wait "$p" || rc=1; done
			[ "$DRY_RUN" = 1 ] && break
			[ "$(date +%s)" -ge "$deadline" ] && break
		done
	else
		local pids=""
		for i in $(seq 1 "$STREAMS_UP"); do
			if [ "$DRY_RUN" = 1 ]; then echo "DRY: curl $flag --connect-timeout=$CONNECT_TIMEOUT --max-time=$UP_MAX_TIME --data-binary @up.bin -w size_upload $UP_URL";
			else curl "$flag" -s --connect-timeout "$CONNECT_TIMEOUT" --max-time "$UP_MAX_TIME" -o /dev/null -w "%{size_upload}\n" --data-binary "@$OUT/up.bin" "$UP_URL" >> "$OUT/sizes-$label.txt" & pids="$pids $!"; fi
		done
		for p in $pids; do wait "$p" || rc=1; done
	fi
	t1=$(now_ns)
	[ "$DRY_RUN" = 1 ] || sleep 2
	stop_sampler
	local bytes dur_s mbps
	bytes=$(awk '{s+=$1} END {print s+0}' "$OUT/sizes-$label.txt" 2>/dev/null || echo 0)
	dur_s=$(python3 -c "print(max(($t1-$t0)/1e9, 1e-9))" 2>/dev/null || echo 1)
	mbps=$(awk -v b="$bytes" -v d="$dur_s" 'BEGIN {printf "%.1f", b*8/d/1e6}')
	# Window record: label, local monotonic window (ns), measured bytes, mode.
	# (Router sampler timestamps are only used inside parse-core-s.py.)
	echo "$label $t0 $t1 $bytes $mode" >> "$OUT/windows.txt"
	echo "window $label: ${dur_s}s bytes=$bytes ${mbps} Mbps ($mode, measured)"
	if [ "$rc" != 0 ]; then echo "ERROR: curl failed during $label" >&2; failures=1; fi
	if [ "$mode" = down ] && [ "$DRY_RUN" != 1 ]; then
		if python3 "$PARSER" "$OUT/sample-$label.txt" > "$OUT/core-$label.txt" 2>"$OUT/core-$label.err"; then
			sed 's/^/  /' "$OUT/core-$label.txt"
		else
			echo "WARNING: core-s parse failed for $label: $(cat "$OUT/core-$label.err")" >&2
			failures=1
		fi
	fi
}

# --- preflight (before trap: usage errors exit 2 untouched) ----------------
for _v in STREAMS_DOWN STREAMS_UP DUR_DOWN CONNECT_TIMEOUT UP_MAX_TIME; do
	eval "_val=\$$_v"
	case "$_val" in ''|*[!0-9]*) echo "ERROR: $_v must be a positive integer (got '$_val')" >&2; exit 2 ;; esac
	[ "$_val" -ge 1 ] || { echo "ERROR: $_v must be >= 1" >&2; exit 2; }
done
# DOWN_MAX_TIME default is derived only now that DUR_DOWN is validated
# numeric (deriving it at assignment time made DUR_DOWN=abc crash with an
# arithmetic/unbound-variable error instead of this clean rc=2).
[ -n "$DOWN_MAX_TIME" ] || DOWN_MAX_TIME=$((DUR_DOWN + 60))
case "$DOWN_MAX_TIME" in ''|*[!0-9]*) echo "ERROR: DOWN_MAX_TIME must be a positive integer (got '$DOWN_MAX_TIME')" >&2; exit 2 ;; esac
[ "$DOWN_MAX_TIME" -ge 1 ] || { echo "ERROR: DOWN_MAX_TIME must be >= 1" >&2; exit 2; }
for _u in DOWN_URL UP_URL; do
	eval "_val=\$$_u"
	case "$_val" in http://*|https://*) ;; *) echo "ERROR: $_u must be an http(s) URL (got '$_val')" >&2; exit 2 ;; esac
done
[ -f "$SAMP" ] || { echo "ERROR: sampler missing: $SAMP" >&2; exit 2; }
[ -f "$PARSER" ] || { echo "ERROR: parser missing: $PARSER" >&2; exit 2; }
if [ "$DRY_RUN" != 1 ]; then
	command -v curl >/dev/null || { echo "ERROR: curl missing" >&2; exit 2; }
	command -v python3 >/dev/null || { echo "ERROR: python3 missing" >&2; exit 2; }
	mkdir -p "$OUT" || exit 2
	[ -f "$OUT/up.bin" ] || truncate -s "$UP_SIZE" "$OUT/up.bin" || { echo "ERROR: cannot create $OUT/up.bin" >&2; exit 2; }
else
	mkdir -p "$OUT" 2>/dev/null || true
fi
: > "$OUT/windows.txt" 2>/dev/null || true

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run_window ipv6-down -6 down
run_window ipv6-up   -6 up
run_window ipv4-down -4 down
run_window ipv4-up   -4 up
echo "DONE failures=$failures"; cat "$OUT/windows.txt"
trap - EXIT INT TERM
exit "$failures"
