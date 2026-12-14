#!/bin/sh
# Reproducible SDK build inside a Debian container with the required host-tools.
# Usage: WORK=/path/to/workdir ./run-in-sdk.sh make -j4 package/kernel/nat46/compile
WORK="$(cd "${WORK:-$PWD/nat46-sdk-work}" && pwd)" || exit 1
[ -d "$WORK/sdk" ] || { echo "SDK missing: $WORK/sdk" >&2; exit 1; }
exec docker run --rm \
  -v "$WORK:/work" \
  -w /work/sdk \
  --user 1000:1000 \
  -e HOME=/work/home \
  -e LC_ALL=C.UTF-8 \
  nat46-sdk-build "$@"
