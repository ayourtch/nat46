#!/bin/sh
# Companion firewall4 tweak: exclude the MAP-T interface from the flowtable.
# RUNS ON THE ROUTER, once, after backup. It is NOT part of the kernel patch.
# Effect: IPv4/MAP-T flows are no longer learned by the flowtable; native IPv6
# hardware offload remains active. The change lives in /usr and is lost on
# apk upgrade firewall4 / sysupgrade: use check-snapshot.sh after any upgrade.
#
# Config (environment): TPL=/usr/share/firewall4/templates/ruleset.uc
#   BACKUP_DIR=/root/nat46-backup  MAPDEV=map-wan6_4  KEEP_BACKUPS=5
#   FW4_BIN=fw4  RELOAD_CMD="/etc/init.d/firewall reload"
#
# Backups are versioned by content hash
# (ruleset.uc.orig-<sha256[:12]>) and rotated (newest KEEP_BACKUPS kept), so a
# backup from before an fw4 upgrade is never restored over a newer template:
# on failure only THIS run's backup (of the exact pre-edit content) is restored.
set -eu

TPL=${TPL:-/usr/share/firewall4/templates/ruleset.uc}
BACKUP_DIR=${BACKUP_DIR:-/root/nat46-backup}
MAPDEV=${MAPDEV:-map-wan6_4}
KEEP_BACKUPS=${KEEP_BACKUPS:-5}
FW4_BIN=${FW4_BIN:-fw4}
RELOAD_CMD=${RELOAD_CMD:-/etc/init.d/firewall reload}

ORIG_FRAG='meta l4proto { tcp, udp } flow offload @ft;'
PATCHED_FRAG="meta l4proto { tcp, udp } iifname != \"$MAPDEV\" oifname != \"$MAPDEV\" flow offload @ft;"

[ -f "$TPL" ] || { echo "ERROR: template not found: $TPL" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "ERROR: sha256sum required" >&2; exit 1; }

mkdir -p "$BACKUP_DIR"
TMPLOG=$(mktemp)
NEWTPL=$(mktemp)
BK=""
MODIFIED=0    # 1 once the template has been rewritten by this run
VALIDATED=0   # 1 once fw4 check has passed on the modified template
RESTORED=0

restore_this_backup() {
	[ "$RESTORED" = 1 ] && return 0
	echo "restoring this run's backup: $BK"
	cp -a "$BK" "$TPL"
	restored_sha=$(sha256sum "$TPL" | awk '{print $1}')
	orig_sha=$(sha256sum "$BK" | awk '{print $1}')
	[ "$restored_sha" = "$orig_sha" ] || { echo "ERROR: restored template hash differs from backup" >&2; return 1; }
	RESTORED=1
	echo "restore verified: sha256=$restored_sha"
}

# On EXIT/INT/TERM: if the template was modified but never validated by
# `fw4 check`, restore this run's backup before exiting (an interrupt
# between the edit and the check must not leave an unchecked template).
# The original exit code is preserved (INT=130, TERM=143 via exit below).
cleanup() {
	rc=$?
	trap - EXIT INT TERM
	if [ "$MODIFIED" = 1 ] && [ "$VALIDATED" = 0 ] && [ "$RESTORED" = 0 ] && [ -n "$BK" ] && [ -f "$BK" ]; then
		echo "interrupted/failing after edit, before successful fw4 check: restoring backup (rc=$rc)" >&2
		restore_this_backup || echo "ERROR: trap restore failed" >&2
	fi
	rm -f "$TMPLOG" "$NEWTPL"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

is_patched() { grep -Fq "$PATCHED_FRAG" "$TPL"; }

# Already patched (complete: both iifname and oifname)? Then nothing to do.
if is_patched; then
	echo "ALREADY_PATCHED"
	exit 0
fi
# The template must contain the expected original fragment EXACTLY ONCE
# (literal, fixed-string match) before we touch anything: 0 = unexpected
# template version, >1 = ambiguous. Either way: clear error, no changes.
count=$(grep -c -F "$ORIG_FRAG" "$TPL" || true)
[ "$count" = 1 ] || {
	echo "ERROR: expected exactly 1 occurrence of the original fragment in $TPL, found $count; refusing to guess (template version changed?)" >&2
	exit 1; }

# Versioned backup of the exact pre-edit content + rotation.
orig_sha=$(sha256sum "$TPL" | awk '{print $1}')
BK="$BACKUP_DIR/ruleset.uc.orig-$(printf '%s' "$orig_sha" | cut -c1-12)"
if [ -f "$BK" ]; then
	bk_sha=$(sha256sum "$BK" | awk '{print $1}')
	[ "$bk_sha" = "$orig_sha" ] || { echo "ERROR: existing backup $BK hash mismatch (name collision/corruption)" >&2; exit 1; }
	echo "backup already present for this template version: $BK"
else
	cp -a "$TPL" "$BK"
	echo "backup: $BK (sha256=$orig_sha)"
fi
# Rotate: keep the newest KEEP_BACKUPS versioned backups.
if [ "$KEEP_BACKUPS" -gt 0 ] 2>/dev/null; then
	ls -t "$BACKUP_DIR"/ruleset.uc.orig-* 2>/dev/null | tail -n "+$((KEEP_BACKUPS + 1))" | while read -r old; do
		[ "$old" = "$BK" ] || { echo "rotating out old backup: $old"; rm -f "$old"; }
	done
fi

echo "--- before ---"; grep -n "flow offload" "$TPL" || true
# Literal replacement via awk index()/substr() (no BRE/regex interpretation
# of {}, ;, @). Written to a temp file first, then copied over the template
# (cat > preserves inode/permissions). MODIFIED is set before the write so
# the trap restores the backup if we are interrupted mid-edit.
MODIFIED=1
if ! awk -v orig="$ORIG_FRAG" -v patched="$PATCHED_FRAG" '
	{ i = index($0, orig); if (i) $0 = substr($0, 1, i-1) patched substr($0, i + length(orig)); print }' \
	"$TPL" > "$NEWTPL"; then
	echo "ERROR: literal replacement failed; restoring backup" >&2
	restore_this_backup
	exit 1
fi
cat "$NEWTPL" > "$TPL"
if ! is_patched; then
	echo "ERROR: replacement did not produce the patched line; restoring backup" >&2
	restore_this_backup
	exit 1
fi
if grep -Fq "$ORIG_FRAG" "$TPL"; then
	echo "ERROR: unpatched flow-offload line still present after replacement; restoring backup" >&2
	restore_this_backup
	exit 1
fi
echo "--- after ---"; grep -n "flow offload" "$TPL" || true
echo "--- diff ---"; diff -u "$BK" "$TPL" || true

echo "--- fw4 check ---"
if "$FW4_BIN" check > "$TMPLOG" 2>&1; then RC=0; else RC=$?; fi
echo "fw4 check rc=$RC"; tail -3 "$TMPLOG" || true
if [ "$RC" -ne 0 ]; then
	echo "CHECK FAILED: restoring this run's backup"
	restore_this_backup
	grep -n "flow offload" "$TPL" || true
	exit 1
fi
VALIDATED=1   # fw4 check passed: trap must no longer auto-restore

if ! $RELOAD_CMD; then
	echo "RELOAD FAILED: restoring this run's backup and reloading once more"
	restore_this_backup
	"$FW4_BIN" check > "$TMPLOG" 2>&1 || true
	$RELOAD_CMD || echo "WARNING: reload after restore also failed"
	exit 1
fi
echo "reload-ok"
echo "--- forward chain ---"
nft list chain inet fw4 forward 2>/dev/null | grep -E "flow|ct state" | head -4 || true
