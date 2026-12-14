#!/bin/sh
# Read-only post-check: verifies that the custom module is loaded and that the
# companion firewall4 template has not been reverted (e.g. by an apk upgrade).
# Usage: ROUTER=router ./check-snapshot.sh [expected-kernel-hash-prefix]
# No changes are made on the router.
set -u
ROUTER="${ROUTER:-router}"
EXPECT="${1:-bcf5e039}"
ssh -o BatchMode=yes -o ConnectTimeout=8 "$ROUTER" '
  echo "model:    $(cat /tmp/sysinfo/model)"
  echo "firmware: $(. /etc/openwrt_release; echo "$DISTRIB_DESCRIPTION")"
  echo "kernel:   $(uname -r)"
  echo "uptime:   $(uptime | sed "s/^ *//")"
  echo
  echo "-- nat46 ----------------------------------------------------"
  echo "lsmod:        $(lsmod | grep nat46 || echo NOT-LOADED)"
  echo "module sha:   $(sha256sum /lib/modules/6.12.112/nat46.ko 2>/dev/null || echo missing)"
  echo "vermagic:     $(modinfo -F vermagic nat46 2>/dev/null || echo n/a)"
  echo "depends:      $(modinfo -F depends nat46 2>/dev/null || echo n/a)"
  echo "control:      $(cat /proc/net/nat46/control 2>/dev/null | tr "\n" ";")"
  echo "wan6_4:       $(ifstatus wan6_4 2>/dev/null | grep -m1 "\"up\"" || echo n/a)"
  echo
  echo "-- firewall4 anti-revert -----------------------------------"
  echo "fw4-mapt-patch: $(grep -q "oifname != \"map-wan6_4\"" /usr/share/firewall4/templates/ruleset.uc && echo present || echo ABSENT-reverted)"
  echo "flowtable rule: $(nft list chain inet fw4 forward 2>/dev/null | grep -m1 "flow offload" || echo none)"
  echo
  echo "-- recent errors -------------------------------------------"
  logread | grep -Ei "error|warn|fail|oops|rcu_sched" | tail -8 || true
' 2>&1
echo
echo "Local note: stock module SHA256 prefix expected on this firmware: $EXPECT"
