#!/bin/sh
# Post-check with assertions: exits NON-ZERO if anything expected is missing
# (module file/hash, loaded module + vermagic, complete fw4 rule, rx-gro-list
# off, single-pass binding). Read-only on the router; no changes are made.
#
# Usage: ROUTER=router ./check-snapshot.sh [expected-sha256-prefix-or-full]
#   $1 / EXPECTED_SHA256   expected module SHA256 (default: stock prefix
#                          bcf5e039; pass your custom build's hash after a
#                          staged/permanent custom install)
#   KVER=6.12.112          kernel release, for the module path (default:
#                          discovered on the router with uname -r)
#   MAPDEV=map-wan6_4  UNDERLAY=eth1.101
#   GRO_DEVS="eth1"        devices that must report rx-gro-list off
#                          (comma/space separated; "" skips that section)
#   SKIP_BINDING=1         skip the single-pass binding assertion (e.g. stock
#                          module without patch 006)
#
# Parameter passing: values are sent as environment assignments in ONE
# ssh command argument, POSIX-single-quoted locally. (Passing them as
# separate ssh argv words is broken: OpenSSH joins argv with single
# spaces without quoting, empty arguments such as KVER="" vanish on the
# join and shift every following parameter.)
#
# Binding check: the kernel prints, in /proc/net/nat46/control, a comment
# line "# fastpath wan <MAPDEV> <UNDERLAY>" when the single-pass binding
# is active, or "# fastpath none" when it is not. Anything else (older
# kernel) is reported as not verifiable = FAIL unless SKIP_BINDING=1.
# Note: the sha256 asserted is the module FILE on disk
# (/lib/modules/<kver>/nat46.ko), not a tmpfs-staged module loaded by
# staged-test.sh.
set -u
ROUTER="${ROUTER:-router}"
EXPECT="${1:-${EXPECTED_SHA256:-bcf5e039}}"
KVER="${KVER:-}"
MAPDEV="${MAPDEV:-map-wan6_4}"
UNDERLAY="${UNDERLAY:-eth1.101}"
GRO_DEVS="${GRO_DEVS-eth1}"
SKIP_BINDING="${SKIP_BINDING:-0}"

for v in "$EXPECT" "$KVER" "$MAPDEV" "$UNDERLAY" "$GRO_DEVS" "$SKIP_BINDING"; do
	case "$v" in
		*"
"*) echo "ERROR: parameter contains a newline: '$v'" >&2; exit 2 ;;
	esac
done

# POSIX single-quoting: 'foo' / 'a'"'"'b' -- safe for spaces and empties.
sq() {
	printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\"'\"'/g")"
}

REMOTE_CMD="EXPECT=$(sq "$EXPECT") KVER=$(sq "$KVER") MAPDEV=$(sq "$MAPDEV") UNDERLAY=$(sq "$UNDERLAY") GRO_DEVS=$(sq "$GRO_DEVS") SKIP_BINDING=$(sq "$SKIP_BINDING") sh -s"

ssh -o BatchMode=yes -o ConnectTimeout=8 "$ROUTER" "$REMOTE_CMD" <<'REMOTE'
set -u
: "${EXPECT:=bcf5e039}" "${KVER:=}" "${MAPDEV:=map-wan6_4}" "${UNDERLAY:=eth1.101}" "${SKIP_BINDING:=0}"
: "${GRO_DEVS-eth1}"   # may legitimately be empty (section skipped); keep set-u safe
GRO_DEVS=${GRO_DEVS-eth1}
[ -n "${KVER}" ] || KVER=$(uname -r)
MOD="/lib/modules/$KVER/nat46.ko"
fail=0
pass() { echo "PASS: $*"; }
bad()  { echo "FAIL: $*"; fail=1; }
info() { echo "INFO: $*"; }

echo "model:    $(cat /tmp/sysinfo/model 2>/dev/null || echo unknown)"
echo "firmware: $(. /etc/openwrt_release 2>/dev/null; echo "${DISTRIB_DESCRIPTION:-unknown}")"
echo "kernel:   $(uname -r)"
echo

echo "-- nat46 module --------------------------------------------"
if [ -f "$MOD" ]; then
	sha=$(sha256sum "$MOD" 2>/dev/null | awk '{print $1}')
	case "$sha" in
		"$EXPECT"*) pass "module sha256 matches expected prefix/full '$EXPECT' ($sha)" ;;
		*) bad "module sha256 mismatch: got $sha, expected '$EXPECT'" ;;
	esac
else
	bad "module file missing: $MOD"
fi
if lsmod 2>/dev/null | grep -q '^nat46 '; then
	pass "nat46 loaded"
else
	bad "nat46 NOT loaded"
fi
# Busybox modinfo on OpenWrt 25.12.6 has NO -F option (exits 255, empty
# output -- verified on a real GL-MT6000): parse the full `modinfo` output
# instead ("vermagic:\t6.12.112 SMP ..."), with -F only as a fallback for
# hosts with kmod's modinfo, then the embedded vermagic= string in the .ko.
modinfo_field() { # $1 field, $2 module name or .ko path
	v=$(modinfo "$2" 2>/dev/null | sed -n "s/^$1:[[:space:]]*//p" | head -n 1)
	[ -n "$v" ] && { printf '%s' "$v"; return 0; }
	modinfo -F "$1" "$2" 2>/dev/null | head -n 1
}
want_vermagic="$(uname -r) SMP mod_unload aarch64"
have_vermagic=$(modinfo_field vermagic nat46)
[ -n "$have_vermagic" ] || have_vermagic=$(grep -a -o 'vermagic=[^ ]* [^ ]* [^ ]* [^ ]*' "$MOD" 2>/dev/null | head -n 1 | sed 's/^vermagic=//')
have_depends=$(modinfo_field depends nat46)
case " $have_depends " in
	*" nf_defrag_ipv6 "*) pass "depends: $have_depends" ;;
	*) bad "depends mismatch: got '$have_depends', expected to contain nf_defrag_ipv6" ;;
esac
if [ "$have_vermagic" = "$want_vermagic" ]; then
	pass "vermagic: $have_vermagic"
else
	bad "vermagic mismatch: got '$have_vermagic', expected '$want_vermagic'"
fi

echo
echo "-- firewall4 anti-revert -----------------------------------"
TPL=/usr/share/firewall4/templates/ruleset.uc
# Both exclusions must be present on the SAME flow-offload line.
if [ -f "$TPL" ] && awk -v m="$MAPDEV" '
	/flow offload/ && index($0, "iifname != \"" m "\"") && index($0, "oifname != \"" m "\"") { found=1 }
	END { exit !found }' "$TPL" 2>/dev/null; then
	pass "fw4 flow-offload rule excludes $MAPDEV (iifname+oifname, same line)"
else
	bad "fw4 flow-offload rule missing/incomplete for $MAPDEV in $TPL (reverted by upgrade?)"
fi

echo
echo "-- rx-gro-list ---------------------------------------------"
if [ -z "$GRO_DEVS" ]; then
	info "skipped (GRO_DEVS empty)"
else
	for d in $(printf '%s' "$GRO_DEVS" | tr ',' ' '); do
		if [ ! -e "/sys/class/net/$d" ]; then
			bad "rx-gro-list: device $d not present"
			continue
		fi
		cur=$(ethtool -k "$d" 2>/dev/null | awk '$1 == "rx-gro-list:" {print $2; exit}')
		if [ "$cur" = "off" ]; then
			pass "rx-gro-list off on $d"
		else
			bad "rx-gro-list on $d is '$cur', expected off (see scripts/10-nat46-gro-fraglist)"
		fi
	done
fi

echo
echo "-- single-pass binding -------------------------------------"
CTRL=/proc/net/nat46/control
if [ "$SKIP_BINDING" = 1 ]; then
	info "skipped (SKIP_BINDING=1)"
elif grep -Fxq "# fastpath wan $MAPDEV $UNDERLAY" "$CTRL" 2>/dev/null; then
	pass "binding active: # fastpath wan $MAPDEV $UNDERLAY"
elif grep -Fxq "# fastpath none" "$CTRL" 2>/dev/null; then
	bad "no single-pass binding active (# fastpath none in $CTRL)"
else
	bad "binding not verifiable: no '# fastpath ...' line in $CTRL (kernel without the fastpath status line?)"
fi

echo
if [ "$fail" = 0 ]; then echo "RESULT: OK"; else echo "RESULT: FAILED"; fi
exit "$fail"
REMOTE
rc=$?
if [ "$rc" = 255 ]; then
	echo "FAIL: ssh to $ROUTER failed (rc=$rc)" >&2
	exit 2
fi
exit "$rc"
