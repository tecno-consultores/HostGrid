#!/bin/sh
# Runs real PostgreSQL 17 integration tests in isolated ephemeral Docker containers.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
PG_IMAGE="${PG_IMAGE:-postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73}"
PY_UV_IMAGE="${PY_UV_IMAGE:-sinfallas/base-python-uv:3.15@sha256:74c174a5e7f7eaa76a37f76e299ef0262e072e2c892b15fd4b4273c6f7a6175d}"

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
    --cap-drop=ALL \
    --cap-add=CHOWN \
    --cap-add=DAC_OVERRIDE \
    --cap-add=FOWNER \
    --cap-add=SETGID \
    --cap-add=SETUID \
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
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    --network "$NET_NAME" \
    -e HOME=/tmp \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e UV_CACHE_DIR=/tmp/uv-cache \
    -e UV_PROJECT_ENVIRONMENT=/tmp/qa-venv \
    -e "HOSTGRID_PG_TEST_URL=postgresql+asyncpg://hostgrid:${PG_PASS}@pgdb:5432/hostgrid_test" \
    -v "$ROOT_DIR/server:/src:ro" \
    -w /src \
    "$PY_UV_IMAGE" bash -c '\
        set -eu; \
        mkdir -p /tmp/srv_work && cp /src/pyproject.toml /src/uv.lock /tmp/srv_work/ && cp -r /src/app /tmp/srv_work/; \
        cd /tmp/srv_work && uv sync --frozen --all-extras --no-install-project -q; \
        cd /src && PYTHONPATH=/src /tmp/qa-venv/bin/pytest -o cache_dir=/tmp/pytest-cache -m postgres --no-cov -v'
