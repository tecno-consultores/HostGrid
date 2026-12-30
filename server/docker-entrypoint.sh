#!/bin/sh
set -eu

dry_run="false"
if [ "$#" -gt 0 ]; then
  if [ "$#" -eq 1 ] && [ "$1" = "--dry-run" ]; then
    dry_run="true"
  else
    echo "ERROR: Unsupported arguments. Usage: docker-entrypoint.sh [--dry-run]" >&2
    exit 2
  fi
fi

cert="${HOSTGRID_TLS_CERTFILE:-}"
key="${HOSTGRID_TLS_KEYFILE:-}"
ca="${HOSTGRID_TLS_CA_CERTS:-}"
run_migrations="${HOSTGRID_RUN_MIGRATIONS:-true}"
workers="${HOSTGRID_UVICORN_WORKERS:-1}"
multiproc_dir="${HOSTGRID_METRICS_MULTIPROC_DIR:-}"

if [ -n "$cert" ] && [ -z "$key" ]; then
  echo "ERROR: HOSTGRID_TLS_CERTFILE requires HOSTGRID_TLS_KEYFILE." >&2
  exit 2
fi
if [ -z "$cert" ] && [ -n "$key" ]; then
  echo "ERROR: HOSTGRID_TLS_KEYFILE requires HOSTGRID_TLS_CERTFILE." >&2
  exit 2
fi
if [ -n "$ca" ] && [ -z "$cert" ]; then
  echo "ERROR: HOSTGRID_TLS_CA_CERTS requires HOSTGRID_TLS_CERTFILE and HOSTGRID_TLS_KEYFILE." >&2
  exit 2
fi

if [ "$run_migrations" != "true" ] && [ "$run_migrations" != "false" ]; then
  echo "ERROR: HOSTGRID_RUN_MIGRATIONS must be 'true' or 'false' (got '$run_migrations')." >&2
  exit 2
fi

case "$workers" in
  ""|*[!0-9]*|0*)
    echo "ERROR: HOSTGRID_UVICORN_WORKERS must be a positive integer >= 1 (got '$workers')." >&2
    exit 2
    ;;
esac

if [ "$workers" -gt 1 ]; then
  rate_limit_backend="${HOSTGRID_RATE_LIMIT_BACKEND:-memory}"
  if [ "$rate_limit_backend" != "postgres" ]; then
    echo "ERROR: HOSTGRID_UVICORN_WORKERS=$workers requires HOSTGRID_RATE_LIMIT_BACKEND=postgres (fail-closed)." >&2
    exit 2
  fi
  export HOSTGRID_ENABLE_EMBEDDED_WORKER="false"
  if [ -z "$multiproc_dir" ]; then
    multiproc_dir="/tmp/hostgrid-metrics"
  fi
  export HOSTGRID_METRICS_MULTIPROC_DIR="$multiproc_dir"
  echo "INFO: HOSTGRID_UVICORN_WORKERS=$workers; embedded worker disabled (use --profile worker) and multiproc metrics dir=$multiproc_dir." >&2
elif [ -n "$multiproc_dir" ]; then
  export HOSTGRID_METRICS_MULTIPROC_DIR="$multiproc_dir"
fi

if [ -n "$cert" ]; then
  port="${HOSTGRID_SERVER_PORT:-8443}"
else
  port="${HOSTGRID_SERVER_PORT:-8000}"
fi

set -- uvicorn app.main:get_asgi_app --factory --host 0.0.0.0 --port "$port" --workers "$workers"
if [ -n "$cert" ]; then
  set -- "$@" --ssl-certfile "$cert" --ssl-keyfile "$key"
  if [ -n "$ca" ]; then
    set -- "$@" --ssl-ca-certs "$ca" --ssl-cert-reqs 2
  fi
fi

if [ "$dry_run" = "true" ]; then
  printf 'MIGRATIONS=%s\n' "$run_migrations"
  printf 'EMBEDDED_WORKER=%s\n' "${HOSTGRID_ENABLE_EMBEDDED_WORKER:-true}"
  printf 'METRICS_MULTIPROC_DIR=%s\n' "${HOSTGRID_METRICS_MULTIPROC_DIR:-}"
  printf 'CMD=%s\n' "$*"
  exit 0
fi

if [ -n "$multiproc_dir" ]; then
  mkdir -p "$multiproc_dir"
fi

if [ "$run_migrations" = "true" ]; then
  alembic upgrade head
fi

exec "$@"
