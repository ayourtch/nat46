#!/bin/sh
# Verify and apply the legacy patches (001-004, 006, 007) in order on a clean
# stock checkout. This is the pre-merge series against the OpenWrt 25.12.6
# pin 04923c5; for current builds prefer the fork-pinned source (MODE=fork
# in build-patched.sh, docs/BUILD.md §3). Kept for the source-level check
# described in docs/BUILD.md §3 ("useful sanity checks").
#
# Usage: ./apply-patches.sh /path/to/stock-checkout
# Env: EXPECTED_BASE=<full commit> (default 04923c5...), ALLOW_DIRTY=1 to
#      apply onto a tree with local changes (not recommended: the resulting
#      tree is then neither stock nor the patch series).
# Exit code is non-zero on any failure. Each patch is --checked immediately
# before it is applied. Rollback on failure reverse-applies ONLY the patches
# this run actually applied (in reverse order) -- it never does a blanket
# `git checkout -- .`, so with ALLOW_DIRTY=1 pre-existing local changes are
# preserved exactly (a patch that failed its --check/applied nothing needs
# no rollback at all).
set -eu
[ $# -eq 1 ] || { echo "usage: $0 <stock-checkout>" >&2; exit 1; }
[ -d "$1" ] || { echo "ERROR: not a directory: $1" >&2; exit 1; }
TARGET="$(cd "$1" && pwd)"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
BASE="${EXPECTED_BASE:-04923c51039e8ca270c6f1dde3f04f3b36958089}"
PATCHDIR="$HERE/patches/04923c5"

[ -d "$PATCHDIR" ] || { echo "ERROR: patch dir missing: $PATCHDIR" >&2; exit 1; }
set -- "$PATCHDIR"/00*.patch
[ -e "$1" ] || { echo "ERROR: no patches found in $PATCHDIR" >&2; exit 1; }
cd "$TARGET"
git rev-parse --git-dir >/dev/null 2>&1 || { echo "ERROR: $TARGET is not a git checkout" >&2; exit 1; }
TOPLEVEL=$(git rev-parse --show-toplevel)
[ "$TOPLEVEL" = "$TARGET" ] || {
  echo "ERROR: $TARGET is not the toplevel of its checkout (toplevel: $TOPLEVEL); refusing (paths in patches are repo-relative)" >&2
  exit 1; }

HEAD_SHA=$(git rev-parse HEAD)
if [ "$HEAD_SHA" != "$BASE" ]; then
  echo "WARNING: HEAD is not $BASE (found $HEAD_SHA)" >&2
fi
if [ -n "$(git status --porcelain)" ] && [ "${ALLOW_DIRTY:-0}" != 1 ]; then
  echo "ERROR: checkout has uncommitted changes; refusing to apply onto a dirty tree (ALLOW_DIRTY=1 to override)" >&2
  exit 1
fi

# Apply in order, checking each patch first. Rollback = `git apply -R` of
# exactly the patches this run applied, newest first. Files/hunks belonging
# to pre-existing local changes (ALLOW_DIRTY=1) are never touched.
applied_list=""
rollback_applied() {
  if [ -z "$applied_list" ]; then
    echo "rollback: nothing applied yet, nothing to undo" >&2
    return 0
  fi
  echo "ERROR: patch series failed; reverse-applying only this run's patches: $applied_list" >&2
  # Reverse order: walk the list backwards.
  _rev=""
  for _b in $applied_list; do _rev="$PATCHDIR/$_b $_rev"; done
  for _p in $_rev; do
    if ! git apply -R "$_p"; then
      echo "WARNING: reverse-apply of $(basename "$_p") failed; leaving tree as-is for manual inspection (local changes were NOT discarded)" >&2
    fi
  done
}

for p in "$PATCHDIR"/00*.patch; do
  echo "--- $(basename "$p") ---"
  if ! git apply --check "$p"; then rollback_applied; exit 1; fi
  if ! git apply "$p"; then rollback_applied; exit 1; fi
  applied_list="$applied_list $(basename "$p")"
done
applied=$applied_list

echo "OK: all patches applied in sequence:$applied"
git diff --stat
