#!/bin/sh
# Runs real PostgreSQL 17 integration tests in isolated ephemeral Docker containers.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
PG_IMAGE="${PG_IMAGE:-postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73}"
PY_IMAGE="${PY_IMAGE:-python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016}"

NET_NAME="hostgrid-pg-net-$$"
DB_NAME="hostgrid-pg-db-$$"
RUNNER_NAME="hostgrid-pg-runner-$$"

cleanup() {
    docker rm -f "$RUNNER_NAME" >/dev/null 2>&1 || true
    docker rm -f "$DB_NAME" >/dev/null 2>&1 || true
    docker network rm "$NET_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

rand_hex() {
    od -An -tx1 -N"$1" /dev/urandom | tr -d ' \t\n'
}

PG_PASS=$(rand_hex 24)
docker network create "$NET_NAME" >/dev/null

docker run -d --rm \
    --name "$DB_NAME" \
    --restart=no \
    --init \
    --cpus=2 \
    --memory=1g \
    --pids-limit=256 \
    --security-opt=no-new-privileges:true \
    --network "$NET_NAME" \
    --network-alias pgdb \
    -e POSTGRES_DB=hostgrid_test \
    -e POSTGRES_USER=hostgrid \
    -e "POSTGRES_PASSWORD=$PG_PASS" \
    "$PG_IMAGE" >/dev/null

ready=0
waited=0
while [ "$waited" -lt 30 ]; do
    if docker exec "$DB_NAME" pg_isready -h 127.0.0.1 -U hostgrid -d hostgrid_test >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 1
    waited=$((waited + 1))
done

if [ "$ready" -ne 1 ]; then
    printf 'Error: ephemeral PostgreSQL 17 container did not become ready within 30s.\n' >&2
    exit 1
fi

docker run --rm \
    --name "$RUNNER_NAME" \
    --restart=no \
    --init \
    --cpus=2 \
    --memory=2g \
    --pids-limit=256 \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    --network "$NET_NAME" \
    -e HOME=/tmp \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e PIP_CACHE_DIR=/tmp/pip-cache \
    -e "HOSTGRID_PG_TEST_URL=postgresql+asyncpg://hostgrid:${PG_PASS}@pgdb:5432/hostgrid_test" \
    -v "$ROOT_DIR/server:/src:ro" \
    -w /src \
    "$PY_IMAGE" sh -c '\
        set -eu; \
        mkdir -p /tmp/build_pkg && cp /src/pyproject.toml /tmp/build_pkg/ && cp -r /src/app /tmp/build_pkg/; \
        python3 -m venv /tmp/venv; \
        /tmp/venv/bin/pip install --quiet "/tmp/build_pkg[dev]"; \
        /tmp/venv/bin/pip uninstall -y --quiet hostgrid-server; \
        PYTHONPATH=/src /tmp/venv/bin/pytest -o cache_dir=/tmp/pytest-cache -m postgres --no-cov -v'
