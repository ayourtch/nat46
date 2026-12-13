#!/bin/bash
# Build the PATCHED kmod-nat46 with the OpenWrt 25.12.6 Filogic SDK.
# Usage: REPO=/path/to/this/repo WORK=/path/to/workdir ./build-patched.sh
set -euo pipefail
REPO="$(cd "${REPO:-$(dirname "$0")/..}" && pwd)"
WORK="$(cd "${WORK:-$PWD/nat46-sdk-work}" && pwd)"
SRC_PATCHES="$REPO/patches/04923c5"
SDK="$WORK/sdk"
RUNNER="$REPO/scripts/run-in-sdk.sh"
ART="$WORK/artifacts"

[ -d "$SRC_PATCHES" ] || { echo "PATCH DIR MISSING: $SRC_PATCHES" >&2; exit 1; }
[ -n "$(ls -A "$SRC_PATCHES")" ] || { echo "PATCH DIR EMPTY: $SRC_PATCHES" >&2; exit 1; }
[ -f "$SDK/Makefile" ] || { echo "SDK NOT READY: $SDK" >&2; exit 1; }

# The OpenWrt package.mk applies everything in patches/ automatically.
mkdir -p "$SDK/package/kernel/nat46/patches"
cp -f "$SRC_PATCHES"/00*.patch "$SDK/package/kernel/nat46/patches/"

# Use a release different from stock (-r1) so apk can replace the package.
# Upstream places PKG_RELEASE after the KernelPackage eval, where it has no effect.
MK="$SDK/package/kernel/nat46/Makefile"
sed -i '/^PKG_RELEASE:=/d' "$MK"
sed -i '/KernelPackage,nat46/i PKG_RELEASE:=2' "$MK"
grep -q '^PKG_RELEASE:=2' "$MK" || { echo "failed to set PKG_RELEASE" >&2; exit 1; }

WORK="$WORK" "$RUNNER" make -j4 package/kernel/nat46/clean > "$WORK/build-patched-clean.log" 2>&1 || true
WORK="$WORK" "$RUNNER" make -j4 package/kernel/nat46/compile > "$WORK/build-patched.log" 2>&1

mkdir -p "$ART/patched"
find "$SDK/bin/packages" -name 'kmod-nat46*.apk' -exec cp -f {} "$ART/patched/" \;
find "$SDK/build_dir" -name 'nat46.ko' -path '*nat46*' -exec cp -f {} "$ART/patched/" \;
echo "=== patched artifacts ==="
find "$ART/patched" -type f -exec sha256sum {} \;
