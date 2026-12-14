#!/bin/sh
# Companion firewall4 tweak: exclude the MAP-T interface from the flowtable.
# RUNS ON THE ROUTER, once, after backup. It is NOT part of the kernel patch.
# Effect: IPv4/MAP-T flows are no longer learned by the flowtable; native IPv6
# hardware offload remains active. The change lives in /usr and is lost on
# apk upgrade firewall4 / sysupgrade: use check-snapshot.sh after any upgrade.
set -eu
TPL=/usr/share/firewall4/templates/ruleset.uc
BK=/root/nat46-backup/ruleset.uc.orig
mkdir -p /root/nat46-backup
[ -f "$BK" ] || cp -a "$TPL" "$BK"
echo "backup: $BK"; ls -l "$BK"
echo "--- before ---"; grep -n "flow offload" "$TPL"
if grep -q 'oifname != "map-wan6_4"' "$TPL"; then
  echo "ALREADY_PATCHED"
  exit 0
fi
sed -i 's/meta l4proto { tcp, udp } flow offload @ft;/meta l4proto { tcp, udp } iifname != "map-wan6_4" oifname != "map-wan6_4" flow offload @ft;/' "$TPL"
echo "--- after ---"; grep -n "flow offload" "$TPL"
echo "--- diff ---"; diff -u "$BK" "$TPL" || true
if fw4 check > /tmp/fw4-check.log 2>&1; then RC=0; else RC=$?; fi
echo "fw4 check rc=$RC"; tail -3 /tmp/fw4-check.log
if [ "$RC" -ne 0 ]; then
  echo "CHECK FAILED: restoring original template"
  cp -a "$BK" "$TPL"
  grep -n "flow offload" "$TPL"
  exit 1
fi
/etc/init.d/firewall reload
echo "reload-ok"
echo "--- forward chain ---"
nft list chain inet fw4 forward | grep -E "flow|ct state" | head -4
