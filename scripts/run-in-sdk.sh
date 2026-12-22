#!/bin/sh
# Reproducible SDK build inside a Debian container with the required host-tools.
# Usage: WORK=/path/to/workdir ./run-in-sdk.sh make -j4 package/kernel/nat46/compile
#
# Config (environment):
#   WORK=...            work dir, mounted at /work (default $PWD/nat46-sdk-work)
#   IMAGE=nat46-sdk-build
#   DOCKERFILE=...      default: <repo>/container/Dockerfile if present,
#                       else $WORK/container/Dockerfile (docs/BUILD.md §2 puts
#                       the copy there). Used only if $IMAGE does not exist yet:
#                       the image is then built from it automatically.
#   DOCKER_USER=1000:1000  (uid:gid inside the container; no root-owned files)
#   DOCKER_BIN=docker
set -eu
WORK_RAW="${WORK:-$PWD/nat46-sdk-work}"
[ -d "$WORK_RAW" ] || { echo "WORK dir missing: $WORK_RAW (create it and extract the SDK there first, docs/BUILD.md §1)" >&2; exit 1; }
WORK="$(cd "$WORK_RAW" && pwd)"
IMAGE="${IMAGE:-nat46-sdk-build}"
DOCKER_USER="${DOCKER_USER:-1000:1000}"
DOCKER_BIN="${DOCKER_BIN:-docker}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
DOCKERFILE="${DOCKERFILE:-}"
if [ -z "$DOCKERFILE" ]; then
	if [ -f "$REPO/container/Dockerfile" ]; then
		DOCKERFILE="$REPO/container/Dockerfile"
	elif [ -f "$WORK/container/Dockerfile" ]; then
		DOCKERFILE="$WORK/container/Dockerfile"
	fi
fi

[ -d "$WORK/sdk" ] || { echo "SDK missing: $WORK/sdk" >&2; exit 1; }
command -v "$DOCKER_BIN" >/dev/null 2>&1 || { echo "ERROR: $DOCKER_BIN not found" >&2; exit 1; }

if ! "$DOCKER_BIN" image inspect "$IMAGE" >/dev/null 2>&1; then
	if [ -n "$DOCKERFILE" ] && [ -f "$DOCKERFILE" ]; then
		echo "image $IMAGE not present: building from $DOCKERFILE"
		"$DOCKER_BIN" build -t "$IMAGE" -f "$DOCKERFILE" "$(dirname "$DOCKERFILE")"
	else
		echo "ERROR: docker image $IMAGE not found and no Dockerfile available." >&2
		echo "Build it (docs/BUILD.md §2) or set DOCKERFILE=/path/to/Dockerfile:" >&2
		echo "  docker build -t $IMAGE \$WORK/container" >&2
		exit 1
	fi
fi

exec "$DOCKER_BIN" run --rm \
  -v "$WORK:/work" \
  -w /work/sdk \
  --user "$DOCKER_USER" \
  -e HOME=/work/home \
  -e LC_ALL=C.UTF-8 \
  "$IMAGE" "$@"
