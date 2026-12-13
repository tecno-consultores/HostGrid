#!/bin/sh
# Runs GNU Make inside an ephemeral non-root Docker container so the host requires only Docker.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
MAKE_IMAGE="${MAKE_IMAGE:-hostgrid-make:local}"

if ! docker image inspect "$MAKE_IMAGE" >/dev/null 2>&1; then
    docker build -t "$MAKE_IMAGE" - < "$ROOT_DIR/deploy/Dockerfile.make"
fi

DOCKER_GID=$(stat -c '%g' /var/run/docker.sock 2>/dev/null || stat -f '%g' /var/run/docker.sock)

exec docker run --rm --restart=no --init \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    --group-add "$DOCKER_GID" \
    -e HOME=/tmp \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$ROOT_DIR:$ROOT_DIR" \
    -w "$ROOT_DIR" \
    "$MAKE_IMAGE" "$@"
