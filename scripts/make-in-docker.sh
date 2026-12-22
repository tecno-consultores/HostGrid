#!/bin/sh
# Runs non-Docker GNU Make targets inside an ephemeral socketless non-root container (Rule Zero).
# Mounting /var/run/docker.sock is strictly forbidden (SEC-03 / QA-DOCKER-SOCK-01);
# run Docker-orchestrating targets directly via host `make` or `docker compose -f docker-compose.qa.yml`.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
MAKE_IMAGE="${MAKE_IMAGE:-hostgrid-make:local}"

if command -v make >/dev/null 2>&1; then
    exec make -C "$ROOT_DIR" "$@"
fi

if ! docker image inspect "$MAKE_IMAGE" >/dev/null 2>&1; then
    docker build -t "$MAKE_IMAGE" - < "$ROOT_DIR/deploy/Dockerfile.make"
fi

exec docker run --rm --restart=no --init --network none --read-only \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -v "$ROOT_DIR:$ROOT_DIR:ro" \
    -w "$ROOT_DIR" \
    "$MAKE_IMAGE" "$@"
