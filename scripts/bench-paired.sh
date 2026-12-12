#!/bin/bash
# Paired A/B of the nat46 single-pass binding on the same module.
# Toggling within one build cancels the session drift that makes
# block-ordered comparisons unreliable (see docs/BENCHMARKS.md).
#
# ROUTER=router URL='http://speedtest.example:8080/download?size=2000000000' \
# MAPDEV=map-wan6_4 UNDERLAY=eth1.101 STREAMS=8 DUR=12 PAIRS=6 ./bench-paired.sh label
set -u
ROUTER=${ROUTER:-router}
URL=${URL:?set URL to a fixed-size HTTP download}
MAPDEV=${MAPDEV:-map-wan6_4}
UNDERLAY=${UNDERLAY:-eth1.101}
IFACE=${IFACE:-eth1}
STREAMS=${STREAMS:-8}
DUR=${DUR:-12}
PAIRS=${PAIRS:-6}
LABEL=${1:-paired}
WORK=${WORK:-/tmp/nat46-paired}
HERE=$(cd "$(dirname "$0")" && pwd)
SAMP="$HERE/sampler-v2.sh"
PARSER="$HERE/parse-core-s.py"
mkdir -p "$WORK"

bind()   { ssh "$ROUTER" "echo 'wan $MAPDEV $UNDERLAY' > /proc/net/nat46/control" >/dev/null 2>&1; }
unbind() { ssh "$ROUTER" "echo 'nowan $MAPDEV' > /proc/net/nat46/control" >/dev/null 2>&1; }

run() { # $1 tag
  local tag=$1 sp pids="" s
  ssh "$ROUTER" "rm -f /tmp/sam.stop; IFACE=$IFACE sh -s" < "$SAMP" > "$WORK/$tag.sam" 2>/dev/null &
  sp=$!
  sleep 2
  for s in $(seq 1 "$STREAMS"); do
    curl -4 -L -s -o /dev/null --max-time "$DUR" "$URL" >/dev/null &
    pids="$pids $!"
  done
  wait $pids
  ssh "$ROUTER" 'touch /tmp/sam.stop' >/dev/null 2>&1
  wait $sp
  echo "$tag: $(python3 "$PARSER" "$WORK/$tag.sam" | sed -n '2p')"
}

echo "warmup"; run "$LABEL-w"
for p in $(seq 1 "$PAIRS"); do
  if [ $((p % 2)) = 1 ]; then
    bind;   run "$LABEL-p$p-on"
    unbind; run "$LABEL-p$p-off"
  else
    unbind; run "$LABEL-p$p-off"
    bind;   run "$LABEL-p$p-on"
  fi
done
