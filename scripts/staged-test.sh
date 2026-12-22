#!/bin/sh
# Staged test for a custom kmod-nat46. RUNS ON THE ROUTER, in the background (nohup).
# If the initial sequence fails, rollback to stock is automatic (no blind reboot:
# reboot only if ALLOW_REBOOT=1 and even the rollback fails). The stock module
# in /lib/modules is never touched here.
#
# OpenWrt 25.12.6 note (docs/RUNBOOK.md §3.1): /sbin/insmod is kmodloader and
# looks modules up BY NAME under /lib/modules/<version>/ (search folders come
# from LD_LIBRARY_PATH), so `insmod /tmp/foo.ko` fails. A tmpfs copy must be
# loaded as:  cp foo.ko /tmp/modules/<kver>/nat46-custom.ko
#              LD_LIBRARY_PATH=/tmp insmod nat46-custom
# Also never `ifdown wan6_4` / `ifup wan6_4`: wan6_4 is a dynamic interface
# created by wan6 (proto map); ifdown/ifup wan6 tears down/recreates it.
#
# Usage (from your workstation):
#   scp nat46-custom.ko router:/root/nat46-backup/nat46.patched.ko
#   ssh router 'nohup sh /root/nat46-backup/staged-test.sh >/dev/null 2>&1 &'
# Then watch: ssh router 'tail -f /root/nat46-backup/staged-test.log'
#
# Config (environment, defaults shown):
#   SRC_MODULE=/root/nat46-backup/nat46.patched.ko   custom .ko to stage
#   EXPECTED_SHA256=                                  if set, staged file must match (full or prefix)
#   EXPECTED_VERMAGIC="<kver> SMP mod_unload aarch64" derived from uname -r if unset
#   WAN_IF=wan6  MAP_IF=wan6_4  MAPDEV=map-wan6_4
#   MOD_NAME=nat46-custom   (stem of the file under /tmp/modules/<kver>/)
#   PING_TARGET=1.1.1.1  PING_GRACE=3  PING_TRIES=10  PING_SLEEP=2
#   WAIT_TRIES=30  WAIT_SLEEP=4  ALLOW_REBOOT=0  DRY_RUN=0
#   LOG=/root/nat46-backup/staged-test.log  OK_MARKER=/tmp/staged-ok
set -u

KVER=$(uname -r)
SRC_MODULE=${SRC_MODULE:-/root/nat46-backup/nat46.patched.ko}
EXPECTED_SHA256=${EXPECTED_SHA256:-}
EXPECTED_VERMAGIC=${EXPECTED_VERMAGIC:-"$KVER SMP mod_unload aarch64"}
WAN_IF=${WAN_IF:-wan6}
MAP_IF=${MAP_IF:-wan6_4}
MAPDEV=${MAPDEV:-map-wan6_4}
MOD_NAME=${MOD_NAME:-nat46-custom}
PING_TARGET=${PING_TARGET:-1.1.1.1}
PING_GRACE=${PING_GRACE:-3}
PING_TRIES=${PING_TRIES:-10}
PING_SLEEP=${PING_SLEEP:-2}
WAIT_TRIES=${WAIT_TRIES:-30}
WAIT_SLEEP=${WAIT_SLEEP:-4}
ALLOW_REBOOT=${ALLOW_REBOOT:-0}
DRY_RUN=${DRY_RUN:-0}
LOG=${LOG:-/root/nat46-backup/staged-test.log}
OK_MARKER=${OK_MARKER:-/tmp/staged-ok}
CTRL=/proc/net/nat46/control
STAGED_TMP=/tmp/modules/$KVER/$MOD_NAME.ko

if [ "$DRY_RUN" != 1 ]; then
	mkdir -p "$(dirname "$LOG")" 2>/dev/null || true
	exec >>"$LOG" 2>&1
fi
echo "=== staged test start $(date) dry_run=$DRY_RUN src=$SRC_MODULE ==="

run() { # run "$@" ; in dry-run just print
	if [ "$DRY_RUN" = 1 ]; then echo "DRY: $*"; return 0; fi
	"$@"
}

# Module state machine (module NAME in lsmod is always "nat46", whatever
# the .ko file is called -- nat46/modules/Makefile: obj-m += nat46.o):
#   LOADED=""      unknown / not yet determined (nothing touched yet)
#   LOADED=stock   the on-disk module is loaded and was never unloaded
#   LOADED=none    module was unloaded by us, nothing loaded since
#   LOADED=custom  our staged module is loaded
# Rollback behaviour follows the state: stock  -> only bring $WAN_IF back up
# (no rmmod retry, no reboot: the stock module is intact); none -> reload
# stock by name; custom -> unload custom, reload stock. Reboot (only with
# ALLOW_REBOOT=1) happens solely when a rollback from none/custom fails,
# i.e. the stock module could not be restored and state is truly uncertain.
LOADED=""
DOWN_DONE=0    # we brought $WAN_IF down (and a restore is owed)
SUCCESS=0

# After wan6_4 reports up, firewall4 may still be reloading: the first
# ping(s) can fail transiently ("Could not translate v4->v6" for a few
# seconds, then OK -- seen live on flint). A single immediate ping is
# therefore a false negative that rolls back a healthy module. Wait a
# short grace period, then retry the ping for a bounded window; only if
# every attempt fails is this a real failure (caller fails + rollback).
wait_ping_ok() {
	if [ "$DRY_RUN" = 1 ]; then echo "DRY: sleep $PING_GRACE; ping $PING_TARGET x$PING_TRIES every ${PING_SLEEP}s"; return 0; fi
	sleep "$PING_GRACE"
	i=0
	while [ "$i" -lt "$PING_TRIES" ]; do
		if ping -c2 -W3 "$PING_TARGET" >/dev/null 2>&1; then
			echo "ping OK on attempt $((i + 1))/$PING_TRIES"
			return 0
		fi
		i=$((i + 1))
		[ "$i" -lt "$PING_TRIES" ] && sleep "$PING_SLEEP"
	done
	return 1
}

wait_map_up() {
	i=0
	while [ "$i" -lt "$WAIT_TRIES" ]; do
		if [ "$DRY_RUN" = 1 ]; then echo "DRY: wait for $MAP_IF up"; return 0; fi
		if ifstatus "$MAP_IF" 2>/dev/null | grep -q '"up": true'; then return 0; fi
		i=$((i + 1)); sleep "$WAIT_SLEEP"
	done
	return 1
}

bring_down() {
	# Only $WAN_IF (never the dynamic $MAP_IF). Delete the MAP device if present.
	if [ "$DRY_RUN" != 1 ]; then
		ifdown "$WAN_IF" 2>/dev/null || true
	fi
	DOWN_DONE=1
	sleep 1
	if [ "$DRY_RUN" = 1 ]; then echo "DRY: del $MAPDEV if present"; return 0; fi
	if [ -e "/sys/class/net/$MAPDEV" ]; then
		if ! printf '%s\n' "del $MAPDEV" > "$CTRL"; then
			echo "WARNING: 'del $MAPDEV' write to $CTRL failed"
		fi
	fi
}

rollback_stock() {
	echo "ROLLBACK ($LOADED -> stock): $1"
	bring_down
	if [ "$DRY_RUN" = 1 ]; then echo "DRY: rmmod/insmod per state; ifup $WAN_IF"; return 0; fi
	case "$LOADED" in
		custom)
			rmmod nat46 2>/dev/null || { echo "ROLLBACK ERROR: rmmod nat46 (custom) failed (in use?)"; return 1; }
			LOADED=none
			# fall through to the none branch below
			;;
	esac
	if [ "$LOADED" = none ]; then
		# Stock by NAME: kmodloader resolves /lib/modules/$KVER/nat46.ko.
		insmod nat46 2>/dev/null || { echo "ROLLBACK ERROR: stock insmod nat46 failed"; return 1; }
		LOADED=stock
	fi
	# LOADED=stock (never unloaded, e.g. rmmod failed pre-swap): the stock
	# module is intact -- only the interface needs bringing back up.
	ifup "$WAN_IF" 2>/dev/null || { echo "ROLLBACK ERROR: ifup $WAN_IF failed"; return 1; }
	DOWN_DONE=0
	if wait_map_up; then
		echo "ROLLBACK OK: $MAP_IF up $(date), module state=$LOADED"
		return 0
	fi
	echo "ROLLBACK ERROR: $MAP_IF still down after ~$((WAIT_TRIES * WAIT_SLEEP))s"
	return 1
}

on_exit() {
	rc=$?
	trap - EXIT INT TERM
	if [ "$SUCCESS" != 1 ] && [ "$DRY_RUN" != 1 ]; then
		# Only roll back when we actually changed something (DOWN_DONE) or
		# the loaded module is not certainly the intact stock one.
		if [ "$DOWN_DONE" = 1 ] || [ "$LOADED" = custom ] || [ "$LOADED" = none ]; then
			pre_state=$LOADED
			if ! rollback_stock "exit handler (rc=$rc)"; then
				echo "FATAL: rollback failed (state was $pre_state)."
				case "$pre_state" in
					stock|"")
						echo "Stock module was never unloaded by us; no reboot. Manual: ifup $WAN_IF (see docs/RUNBOOK.md §3.3)."
						;;
					*)
						echo "Stock module could not be restored; state is uncertain."
						if [ "$ALLOW_REBOOT" = 1 ]; then
							echo "ALLOW_REBOOT=1: rebooting (stock is reloaded from /lib/modules at boot)"
							sync; reboot; sleep 10
						else
							echo "Not rebooting blindly (set ALLOW_REBOOT=1 to allow it). Manual recovery: reboot via ssh, or see docs/RUNBOOK.md §3.3."
						fi
						;;
				esac
				[ "$rc" = 0 ] && rc=1
			fi
		fi
	fi
	exit "$rc"
}
trap on_exit EXIT INT TERM

fail() { echo "ERROR: $1"; exit 1; }

# --- 0. Verify the staged file BEFORE touching anything ---------------------
[ -f "$SRC_MODULE" ] || fail "custom module missing: $SRC_MODULE"
actual_sha=$(sha256sum "$SRC_MODULE" | awk '{print $1}')
echo "custom: $actual_sha  $SRC_MODULE"
if [ -n "$EXPECTED_SHA256" ]; then
	case "$actual_sha" in
		"$EXPECTED_SHA256"*) echo "sha256 match (expected prefix/full: $EXPECTED_SHA256)" ;;
		*) fail "sha256 mismatch: got $actual_sha, expected $EXPECTED_SHA256" ;;
	esac
fi
# vermagic: modinfo on the router only resolves /lib/modules, so check the
# embedded string in the .ko (RUNBOOK §3.1 step 1); fall back to modinfo.
if grep -aFq "vermagic=$EXPECTED_VERMAGIC" "$SRC_MODULE" 2>/dev/null; then
	echo "vermagic OK: $EXPECTED_VERMAGIC"
elif command -v modinfo >/dev/null 2>&1 && [ "$(modinfo "$SRC_MODULE" 2>/dev/null | sed -n 's/^vermagic:[[:space:]]*//p' | head -n 1)" = "$EXPECTED_VERMAGIC" ]; then
	# (busybox modinfo has no -F on OpenWrt 25.12.6, rc=255: parse full output)
	echo "vermagic OK (modinfo): $EXPECTED_VERMAGIC"
else
	fail "vermagic mismatch: expected '$EXPECTED_VERMAGIC' in $SRC_MODULE"
fi
if command -v modinfo >/dev/null 2>&1; then
	modinfo "$SRC_MODULE" 2>/dev/null | grep -E 'vermagic|depends' || true
fi

[ "$DRY_RUN" = 1 ] && { echo "DRY RUN: checks passed, no changes made"; exit 0; }

# --- 1. Stage into the tmpfs module folder kmodloader searches --------------
mkdir -p "/tmp/modules/$KVER" || fail "cannot create /tmp/modules/$KVER"
cp "$SRC_MODULE" "$STAGED_TMP" || fail "cannot copy module to $STAGED_TMP"
staged_sha=$(sha256sum "$STAGED_TMP" | awk '{print $1}')
[ "$staged_sha" = "$actual_sha" ] || fail "staged copy sha256 differs ($staged_sha != $actual_sha)"

# The loaded module is always named "nat46" (see state machine note above).
# On a real router it IS normally loaded at boot by kmodloader (33-nat46) --
# that is the expected starting point for the swap below, not an error:
# LOADED=stock here means "the on-disk module (whatever kmodloader loaded)
# is currently in RAM" (lsmod cannot distinguish stock from a previously
# staged custom build; either way step 2 unloads it and rollback reloads
# the on-disk one by name, per RUNBOOK §3.3). Not loaded -> LOADED=none.
if lsmod 2>/dev/null | grep -q '^nat46 '; then
	LOADED=stock
	echo "INFO: nat46 already loaded (expected: kmodloader autoloads it at boot); will unload/swap it in step 2"
else
	LOADED=none
	echo "INFO: nat46 not currently loaded; will load the staged module in step 2"
fi

# --- 2. Down, unload stock (if any), load custom by name --------------------
bring_down
if lsmod 2>/dev/null | grep -q '^nat46 '; then
	LOADED=stock
	if ! rmmod nat46; then
		# Stock still loaded and intact: fail cleanly. The exit trap will
		# ONLY bring $WAN_IF back up -- no rmmod retry, no reboot.
		fail "rmmod nat46 failed (module in use?); nothing swapped, stock intact, exit trap restores $WAN_IF only"
	fi
	LOADED=none
fi

if ! LD_LIBRARY_PATH=/tmp insmod "$MOD_NAME"; then
	fail "custom insmod $MOD_NAME failed"
fi
LOADED=custom
rm -f "$STAGED_TMP"   # loaded module stays in RAM; tmpfs copy not needed (RUNBOOK §3.1)
echo "custom loaded: $(lsmod | grep nat46 || echo '?')"

# --- 3. Up and verify ---------------------------------------------------------
ifup "$WAN_IF" || fail "ifup $WAN_IF failed"
DOWN_DONE=0
wait_map_up || fail "$MAP_IF not up within ~$((WAIT_TRIES * WAIT_SLEEP))s"

if ! wait_ping_ok; then
	fail "IPv4 ping to $PING_TARGET failed after $PING_GRACE s grace + $PING_TRIES tries every ${PING_SLEEP}s"
fi

echo "STAGED OK: custom active, $MAP_IF up, IPv4 ping ok $(date)"
echo staged-ok > "$OK_MARKER" 2>/dev/null || true
dmesg 2>/dev/null | tail -5 || true
SUCCESS=1
exit 0
