#!/bin/sh
# Verify and apply the patches (001-004, 006) in order on a clean stock checkout.
# Usage: ./apply-patches.sh /path/to/stock-checkout
set -eu
[ $# -eq 1 ] || { echo "usage: $0 <stock-checkout>" >&2; exit 1; }
TARGET="$(cd "$1" && pwd)"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$TARGET"
BASE=04923c51039e8ca270c6f1dde3f04f3b36958089
[ "$(git rev-parse HEAD)" = "$BASE" ] || {
  echo "WARNING: HEAD is not $BASE (found $(git rev-parse --short HEAD))" >&2
}
for p in "$HERE"/patches/04923c5/00*.patch; do
  echo "--- $(basename "$p") ---"
  git apply --check "$p"
  git apply "$p"
done
echo "OK: all patches applied in sequence"
git diff --stat
