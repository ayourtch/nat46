#!/bin/bash
# A/B benchmark rig (run from the workstation, not from the router).
# Usage: ROUTER=router OUT=./bench-results ./bench.sh
# Needs ssh access to the router and curl. Point the endpoints at your own
# servers if Cloudflare/OVH rate-limit you; keep the same endpoints for A/B.
set -u
ROUTER="${ROUTER:-router}"
OUT="${OUT:-$PWD/bench-results}"
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$OUT"
cd "$(dirname "$OUT")" || exit 1
[ -f up.bin ] || truncate -s 200M up.bin
: > "$OUT/windows.txt"

run_down() {
  label=$1; flag=$2
  echo "=== $label flag=$flag mode=down (4 streams, ~15s) ==="
  ssh -o ConnectTimeout=5 "$ROUTER" 'sh -s' < "$HERE/sampler.sh" > "$OUT/sample-$label.txt" 2>/dev/null &
  SPID=$!
  sleep 2
  T0=$(date +%s)
  : > "$OUT/sizes-$label.txt"
  while :; do
    PIDS=()
    for i in 1 2 3 4; do
      curl "$flag" -s -o /dev/null -w "%{size_download}\n" \
        "https://proof.ovh.net/files/10Mb.dat" >> "$OUT/sizes-$label.txt" & PIDS+=($!)
    done
    wait "${PIDS[@]}"
    NOW=$(date +%s); EL=$((NOW-T0))
    [ "$EL" -ge 15 ] && break
  done
  T1=$(date +%s)
  BYTES=$(awk '{s+=$1} END {print s+0}' "$OUT/sizes-$label.txt")
  sleep 2
  kill "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null
  echo "$label $T0 $T1 $BYTES" >> "$OUT/windows.txt"
  echo "window $label: $T0 -> $T1 ($((T1-T0))s) bytes=$BYTES"
}

run_up() {
  label=$1; flag=$2
  echo "=== $label flag=$flag mode=up (2 streams) ==="
  ssh -o ConnectTimeout=5 "$ROUTER" 'sh -s' < "$HERE/sampler.sh" > "$OUT/sample-$label.txt" 2>/dev/null &
  SPID=$!
  sleep 2
  T0=$(date +%s)
  PIDS=()
  for i in 1 2; do
    curl "$flag" -s -o /dev/null --data-binary @up.bin \
      "https://speed.cloudflare.com/__up" & PIDS+=($!)
  done
  wait "${PIDS[@]}"
  T1=$(date +%s)
  sleep 2
  kill "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null
  echo "$label $T0 $T1 400000000" >> "$OUT/windows.txt"
  echo "window $label: $T0 -> $T1 ($((T1-T0))s)"
}

run_down ipv6-down -6
run_up   ipv6-up   -6
run_down ipv4-down -4
run_up   ipv4-up   -4
echo DONE; cat "$OUT/windows.txt"
