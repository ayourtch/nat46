#!/bin/sh
# Staged test for a custom kmod-nat46. RUNS ON THE ROUTER, in the background (nohup).
# If the initial sequence fails, rollback to stock is automatic.
# The stock module in /lib/modules is never touched here.
#
# Usage (from your workstation):
#   scp nat46-custom.ko router:/root/nat46-backup/nat46.patched.ko
#   ssh router 'nohup sh /root/nat46-backup/staged-test.sh >/dev/null 2>&1 &'
# Then watch: ssh router 'tail -f /root/nat46-backup/staged-test.log'
LOG=/root/nat46-backup/staged-test.log
exec >>"$LOG" 2>&1
echo "=== staged test start $(date) ==="

rollback() {
  echo "ROLLBACK: $1"
  ifdown wan6_4 2>/dev/null; ifdown wan6 2>/dev/null; sleep 1
  echo del map-wan6_4 > /proc/net/nat46/control 2>/dev/null || true
  sleep 1
  if ! rmmod nat46 2>/dev/null; then
    echo "rmmod failed: reboot (stock is reloaded from /lib/modules)"
    sync; reboot; sleep 10
  fi
  if ! insmod /lib/modules/6.12.112/nat46.ko 2>/dev/null; then
    echo "stock insmod failed: reboot"
    sync; reboot; sleep 10
  fi
  ifup wan6; sleep 3; ifup wan6_4
  for i in $(seq 1 30); do
    if ifstatus wan6_4 2>/dev/null | grep -q '"up": true'; then
      echo "ROLLBACK OK: wan6_4 up $(date)"; return 0
    fi
    sleep 4
  done
  echo "ROLLBACK: wan6_4 still down after ~2min, rebooting to stock"
  sync; reboot; sleep 10
}

[ -f /root/nat46-backup/nat46.patched.ko ] || { echo "ERROR: custom module missing"; exit 1; }
cp /root/nat46-backup/nat46.patched.ko /tmp/nat46.patched.ko
echo "custom: $(sha256sum /tmp/nat46.patched.ko)"
modinfo /tmp/nat46.patched.ko | grep -E "vermagic|depends" || true

ifdown wan6_4 2>/dev/null; ifdown wan6 2>/dev/null; sleep 1
echo del map-wan6_4 > /proc/net/nat46/control 2>/dev/null || true
sleep 1

if ! rmmod nat46; then
  echo "ABORT: rmmod failed (module in use?), no swap performed, bringing interfaces back"
  ifup wan6; sleep 2; ifup wan6_4; exit 1
fi

if ! insmod /tmp/nat46.patched.ko; then
  echo "ABORT: custom insmod failed"
  rollback "custom insmod failed"
  exit 1
fi
echo "custom loaded: $(lsmod | grep nat46)"

ifup wan6; sleep 3; ifup wan6_4
UP=0
for i in $(seq 1 30); do
  if ifstatus wan6_4 2>/dev/null | grep -q '"up": true'; then UP=1; break; fi
  sleep 4
done
if [ "$UP" != 1 ]; then
  rollback "wan6_4 not up within ~2min"
  exit 1
fi

if ! ping -c2 -W3 1.1.1.1 >/dev/null 2>&1; then
  rollback "IPv4 ping failed"
  exit 1
fi

echo "STAGED OK: custom active, wan6_4 up, IPv4 ping ok $(date)"
echo staged-ok > /tmp/staged-ok
dmesg 2>/dev/null | tail -5
exit 0
