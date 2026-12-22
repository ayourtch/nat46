#!/bin/bash
# Build the patched kmod-nat46 with the OpenWrt 25.12.6 Filogic SDK.
#
# Modes (MODE=...):
#   fork   (DEFAULT, recommended per docs/BUILD.md §3): pin this fork in the
#          SDK package Makefile instead of applying patches. Source version
#          defaults to this repo's HEAD commit (FORK_VERSION=... to override,
#          FORK_URL=... default https://github.com/tosomax/nat46.git).
#          WARNING: a fork build only includes COMMITTED code. If this repo
#          has uncommitted changes they are NOT included -- the script warns
#          and points at MODE=local.
#   local  : build the working tree of this repo as-is (uncommitted fixes
#          included) via a one-commit snapshot in $WORK/local-src used as a
#          file:// git source. Use this while a branch (e.g.
#          fix/nat46-robustness) has changes that are not committed/pushed.
#          The URL is written in CONTAINER coordinates: run-in-sdk.sh mounts
#          $WORK at /work, so the snapshot is file:///work/local-src/nat46
#          inside Docker (computed from the WORK-relative path, not the
#          host path, which does not exist in the container).
#   legacy : historical path, kept for compatibility -- copy
#          patches/04923c5/00*.patch into the SDK package and set
#          PKG_RELEASE:=2; builds against the stock 04923c51 source pinned
#          by the unmodified OpenWrt Makefile (fails if the Makefile is not
#          stock, instead of silently building the wrong source).
#
# Artifacts land in $WORK/artifacts/<mode>/ : the fresh .apk (searched in
# bin/targets/*/*/packages, the 25.12.6 layout, freshness-gated by mtime),
# nat46.ko = the STRIPPED module extracted from that apk (what apk installs
# on the router; used by staged-test.sh), and nat46.unstripped.ko = the
# build_dir module with debug_info, kept for debugging only.
#
# Usage: REPO=/path/to/this/repo WORK=/path/to/workdir MODE=fork ./build-patched.sh
# Other env: EXPECTED_KERNEL=6.12.112 EXPECTED_VERMAGIC="<kver> SMP mod_unload aarch64"
#   PKG_RELEASE=9 (fork/local) LEGACY_PKG_RELEASE=2 SDK_SHA256= (optional;
#   verified if a matching SDK tarball is present in $WORK/dl)
set -euo pipefail
REPO="$(cd "${REPO:-$(dirname "$0")/..}" && pwd)"
MODE="${MODE:-fork}"
WORK="$(cd "${WORK:-$PWD/nat46-sdk-work}" && pwd)"
SDK="$WORK/sdk"
RUNNER="$REPO/scripts/run-in-sdk.sh"
ART="$WORK/artifacts"
EXPECTED_KERNEL="${EXPECTED_KERNEL:-6.12.112}"
EXPECTED_VERMAGIC="${EXPECTED_VERMAGIC:-$EXPECTED_KERNEL SMP mod_unload aarch64}"
PKG_REL="${PKG_RELEASE:-9}"
LEGACY_PKG_RELEASE="${LEGACY_PKG_RELEASE:-2}"

[ -f "$SDK/Makefile" ] || { echo "SDK NOT READY: $SDK (extract the 25.12.6 SDK there first, docs/BUILD.md §1)" >&2; exit 1; }
[ -x "$RUNNER" ] || { echo "runner missing/not executable: $RUNNER" >&2; exit 1; }

# Optional SDK tarball checksum (docs/BUILD.md §1 reference value).
SDK_TARBALL=$(ls "$WORK"/dl/openwrt-sdk-25.12.6-*.tar.zst 2>/dev/null | head -1 || true)
if [ -n "${SDK_SHA256:-}" ] && [ -n "$SDK_TARBALL" ]; then
	echo "verifying SDK tarball $SDK_TARBALL"
	echo "$SDK_SHA256  $SDK_TARBALL" | sha256sum -c - || { echo "SDK SHA256 MISMATCH" >&2; exit 1; }
elif [ -n "$SDK_TARBALL" ]; then
	echo "note: SDK tarball present ($SDK_TARBALL); set SDK_SHA256=$(sha256sum "$SDK_TARBALL" | awk '{print $1}') to pin it"
fi

MK="$SDK/package/kernel/nat46/Makefile"
[ -f "$MK" ] || { echo "SDK package Makefile missing: $MK" >&2; exit 1; }

set_pkg_var() { # $1 name $2 value -- replace or insert in the pre-include header block
	grep -q "^$1:=" "$MK" && sed -i "s|^$1:=.*|$1:=$2|" "$MK" || sed -i "/^PKG_NAME:=/a $1:=$2" "$MK"
	grep -q "^$1:=$2\$" "$MK" || { echo "failed to set $1:=$2 in $MK" >&2; exit 1; }
}
set_pkg_release_before_eval() { # $1 release -- must precede the eval line (BUILD.md §3)
	sed -i '/^PKG_RELEASE:=/d' "$MK"
	awk -v rel="$1" '{ if (index($0, "KernelPackage,nat46))")) print "PKG_RELEASE:=" rel; print }' "$MK" > "$MK.tmp" \
		|| { echo "failed to edit $MK" >&2; exit 1; }
	mv "$MK.tmp" "$MK"
	grep -q "^PKG_RELEASE:=$1$" "$MK" || { echo "failed to set PKG_RELEASE:=$1 before KernelPackage eval" >&2; exit 1; }
	awk '/^PKG_RELEASE:=/{rel=NR} /KernelPackage,nat46\)\)/{if (!rel || rel > NR) exit 1} END{}' "$MK" \
		|| { echo "PKG_RELEASE is not before the KernelPackage eval in $MK" >&2; exit 1; }
}

case "$MODE" in
fork|local)
	SRC_URL="${FORK_URL:-https://github.com/tosomax/nat46.git}"
	if [ "$MODE" = fork ]; then
		SRC_VERSION="${FORK_VERSION:-$(git -C "$REPO" rev-parse HEAD)}"
		if [ -n "$(git -C "$REPO" status --porcelain 2>/dev/null)" ]; then
			echo "WARNING: $REPO has uncommitted changes; MODE=fork builds only committed $SRC_VERSION." >&2
			echo "         Use MODE=local to include the working tree (e.g. uncommitted branch fixes)." >&2
		fi
	else
		SRC_DIR="$WORK/local-src/nat46"
		rm -rf "$SRC_DIR"; mkdir -p "$SRC_DIR"
		(cd "$REPO" && tar --exclude=.git -cf - .) | (cd "$SRC_DIR" && tar -xf -)
		git -C "$SRC_DIR" init -q
		git -C "$SRC_DIR" add -A
		git -C "$SRC_DIR" -c user.email=build@localhost -c user.name=nat46-build \
			commit -qm "local snapshot for SDK build ($(git -C "$REPO" rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)@HEAD $(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo '?'))"
		SRC_VERSION=$(git -C "$SRC_DIR" rev-parse HEAD)
		# Container path mapping: run-in-sdk.sh mounts $WORK at /work, and
		# the make runs inside Docker -- a host file:// path would not exist
		# there. $SRC_DIR is $WORK/local-src/nat46, so inside the container
		# it is /work/local-src/nat46. Compute it from the WORK-relative
		# path (and verify the prefix) instead of hard-coding.
		case "$SRC_DIR" in
			"$WORK"/*) _rel=${SRC_DIR#"$WORK"/} ;;
			*) echo "ERROR: local snapshot $SRC_DIR is not under WORK=$WORK; cannot map it into the container" >&2; exit 1 ;;
		esac
		SRC_URL="file:///work/$_rel"
		SRC_DATE="${FORK_DATE:-$(git -C "$SRC_DIR" log -1 --format=%cs 2>/dev/null | tr '-' '.')}"
		echo "local snapshot: host=$SRC_DIR container=$SRC_URL @ $SRC_VERSION (uncommitted changes included)"
	fi
	if [ "$MODE" = fork ]; then
		SRC_DATE="${FORK_DATE:-$(git -C "$REPO" log -1 --format=%cs 2>/dev/null | tr '-' '.' || date +%Y.%m.%d)}"
	fi
	[ -n "${SRC_DATE:-}" ] || SRC_DATE=$(date +%Y.%m.%d)
	set_pkg_var PKG_SOURCE_URL "$SRC_URL"
	set_pkg_var PKG_SOURCE_PROTO git
	set_pkg_var PKG_SOURCE_VERSION "$SRC_VERSION"
	set_pkg_var PKG_SOURCE_DATE "$SRC_DATE"
	set_pkg_var PKG_MIRROR_HASH skip
	set_pkg_release_before_eval "$PKG_REL"
	# The pinned fork source already contains all patches; residual patch
	# files from a previous legacy build must not be applied on top.
	rm -f "$SDK/package/kernel/nat46/patches/"*.patch
	echo "mode=$MODE source=$SRC_URL version=$SRC_VERSION release=$PKG_REL"
	;;
legacy)
	SRC_PATCHES="$REPO/patches/04923c5"
	[ -d "$SRC_PATCHES" ] || { echo "PATCH DIR MISSING: $SRC_PATCHES" >&2; exit 1; }
	[ -n "$(ls -A "$SRC_PATCHES")" ] || { echo "PATCH DIR EMPTY: $SRC_PATCHES" >&2; exit 1; }
	grep -q '^PKG_SOURCE_VERSION:=04923c51039e8ca270c6f1dde3f04f3b36958089$' "$MK" || {
		echo "LEGACY mode requires the stock (unmodified) OpenWrt Makefile pinning 04923c5;" >&2
		echo "this SDK Makefile is not stock. Re-extract the SDK package Makefile, or use MODE=fork/local." >&2
		exit 1; }
	mkdir -p "$SDK/package/kernel/nat46/patches"
	cp -f "$SRC_PATCHES"/00*.patch "$SDK/package/kernel/nat46/patches/"
	set_pkg_release_before_eval "$LEGACY_PKG_RELEASE"
	echo "mode=legacy patches=$SRC_PATCHES release=$LEGACY_PKG_RELEASE (stock 04923c51 source)"
	;;
*)
	echo "ERROR: unknown MODE='$MODE' (fork|local|legacy)" >&2; exit 2 ;;
esac

# Clean the artifact dir up front (before defconfig/build): a stale
# .ko/.apk from a previous run must never satisfy this run's checks,
# not even if this run fails before compiling.
OUTDIR="$ART/$MODE"
rm -rf "$OUTDIR"; mkdir -p "$OUTDIR"

BUILD_START=$(date +%s)   # artifacts must be newer than this (freshness gate)

# defconfig is mandatory in a fresh SDK (docs/BUILD.md §2).
if [ ! -f "$SDK/.config" ]; then
	echo "no .config yet: running make defconfig"
	WORK="$WORK" "$RUNNER" make defconfig > "$WORK/build-patched-defconfig.log" 2>&1 || { tail -20 "$WORK/build-patched-defconfig.log" >&2; exit 1; }
fi

mkdir -p "$WORK" "$ART"
WORK="$WORK" "$RUNNER" make -j4 package/kernel/nat46/clean > "$WORK/build-patched-clean.log" 2>&1 || true
WORK="$WORK" "$RUNNER" make -j4 package/kernel/nat46/compile > "$WORK/build-patched.log" 2>&1 || {
	echo "BUILD FAILED, last log lines:" >&2; tail -30 "$WORK/build-patched.log" >&2; exit 1; }

# --- collect artifacts from THIS build -------------------------------------
# OpenWrt 25.12.6 SDK layout: target packages land in
#   $SDK/bin/targets/<target>/<subtarget>/packages/   (e.g. .../mediatek/filogic/packages/)
# NOT in $SDK/bin/packages (that only exists on some SDK layouts; kept as a
# fallback candidate). Candidates in the SDK bin dir accumulate across
# builds, so selection is by FRESHNESS: newest .apk/.ko with mtime at/after
# BUILD_START (2s slack for clock granularity). A stale-only result fails.
newest_fresh() { # $1..$n = files; echoes newest fresh path or nothing
	best=""; best_t=-1
	for f in "$@"; do
		[ -f "$f" ] || continue
		t=$(stat -c %Y "$f" 2>/dev/null || echo 0)
		[ "$t" -ge $((BUILD_START - 2)) ] || continue
		if [ "$t" -gt "$best_t" ]; then best_t=$t; best=$f; fi
	done
	[ -n "$best" ] && printf '%s\n' "$best"
	return 0   # never fail callers under set -e (empty result is valid)
}

APK=""
for d in "$SDK"/bin/targets/*/*/packages "$SDK/bin/packages"; do
	[ -d "$d" ] || continue
	for f in "$d"/kmod-nat46*.apk; do
		p=$(newest_fresh "${APK:-}" "$f")   # running newest-wins fold
		[ -n "$p" ] && APK=$p
	done
done
[ -n "$APK" ] || {
	echo "ERROR: no fresh kmod-nat46*.apk from this build under $SDK/bin/targets/*/*/packages (or bin/packages)" >&2
	echo "       (stale apks from previous builds are not accepted; check the compile log: $WORK/build-patched.log)" >&2
	exit 1; }
cp -f "$APK" "$OUTDIR/"
echo "apk (this build): $APK"

KO_UNSTRIPPED=""
best_t=-1
while IFS= read -r f; do
	t=$(stat -c %Y "$f" 2>/dev/null || echo 0)
	[ "$t" -ge $((BUILD_START - 2)) ] || continue
	if [ "$t" -gt "$best_t" ]; then best_t=$t; KO_UNSTRIPPED=$f; fi
done < <(find "$SDK/build_dir" -name 'nat46.ko' -path '*nat46*' 2>/dev/null)
[ -n "$KO_UNSTRIPPED" ] || { echo "ERROR: no fresh nat46.ko from this build under $SDK/build_dir" >&2; exit 1; }
cp -f "$KO_UNSTRIPPED" "$OUTDIR/nat46.unstripped.ko"
echo "unstripped ko (this build, debug): $KO_UNSTRIPPED"

# nat46.ko artifact = the STRIPPED module, i.e. exactly what the .apk
# installs on the router (installed-size ~65k vs ~400k unstripped with
# debug_info; hashes in docs/BUILD.md are stripped-listed). That is the
# file staged-test.sh loads onto the router. The unstripped copy above is
# kept alongside as nat46.unstripped.ko for debugging.
EXTRACT_DIR=$(mktemp -d "$WORK/.apk-extract.XXXXXX")
trap 'rm -rf "$EXTRACT_DIR"' EXIT
APK_BIN_HOST="${APK_BIN:-}"
[ -n "$APK_BIN_HOST" ] || [ ! -x "$SDK/staging_dir/host/bin/apk" ] || APK_BIN_HOST="$SDK/staging_dir/host/bin/apk"
EXTRACTED_KO=""
if [ -n "$APK_BIN_HOST" ] && (cd "$EXTRACT_DIR" && "$APK_BIN_HOST" extract --allow-untrusted "$APK" >/dev/null 2>&1); then
	EXTRACTED_KO=$(find "$EXTRACT_DIR" -name 'nat46.ko' | head -n 1)
fi
if [ -n "$EXTRACTED_KO" ] && [ -f "$EXTRACTED_KO" ]; then
	cp -f "$EXTRACTED_KO" "$OUTDIR/nat46.ko"
	echo "stripped ko: extracted from apk ($EXTRACTED_KO)"
else
	STRIP_BIN=$(ls "$SDK"/staging_dir/toolchain-*/bin/*strip 2>/dev/null | head -n 1 || true)
	if [ -n "$STRIP_BIN" ] && [ -x "$STRIP_BIN" ]; then
		cp -f "$KO_UNSTRIPPED" "$OUTDIR/nat46.ko"
		"$STRIP_BIN" --strip-debug "$OUTDIR/nat46.ko"
		echo "stripped ko: produced with $STRIP_BIN (apk extraction unavailable)"
	else
		cp -f "$OUTDIR/nat46.unstripped.ko" "$OUTDIR/nat46.ko"
		echo "WARNING: could not extract/strip the ko (no usable apk/strip tool); OUTDIR/nat46.ko is the UNSTRIPPED module (loadable, but not byte-identical to what the apk installs)" >&2
	fi
fi
rm -rf "$EXTRACT_DIR"; trap - EXIT
[ -f "$OUTDIR/nat46.ko" ] || { echo "ERROR: no nat46.ko produced by this build in $OUTDIR" >&2; exit 1; }

echo "=== $MODE artifacts ==="
find "$OUTDIR" -type f -exec sha256sum {} \;
# Vermagic check on the built module (modinfo if available, else the
# embedded vermagic= string; an apk kernel dep alone is not sufficient).
# Presence of nat46.ko was required above, so this always runs.
for ko in "$OUTDIR"/nat46.ko; do
	[ -f "$ko" ] || { echo "ERROR: expected built module missing: $ko" >&2; exit 1; }
	# Parse full `modinfo` output first: busybox modinfo (OpenWrt) has no
	# -F; kmod's modinfo prints the same "vermagic:\t..." line. Fallbacks:
	# -F (kmod hosts), then the embedded vermagic= string.
	got=""
	if command -v modinfo >/dev/null 2>&1; then
		got=$(modinfo "$ko" 2>/dev/null | sed -n 's/^vermagic:[[:space:]]*//p' | head -n 1)
		[ -n "$got" ] || got=$(modinfo -F vermagic "$ko" 2>/dev/null | head -n 1)
	fi
	[ -n "$got" ] || got=$(grep -a -o 'vermagic=[^ ]* [^ ]* [^ ]* [^ ]*' "$ko" | head -1 | sed 's/^vermagic=//')
	[ "$got" = "$EXPECTED_VERMAGIC" ] || { echo "ERROR: vermagic mismatch for $ko: got '$got', expected '$EXPECTED_VERMAGIC'" >&2; exit 1; }
	echo "vermagic OK: $got ($ko)"
done
echo "OK: $MODE build artifacts in $OUTDIR"
