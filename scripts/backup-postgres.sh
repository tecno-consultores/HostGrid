#!/bin/sh
# HostGrid PostgreSQL 17 Dockerized Backup Script with SHA-256 verification (POSIX sh).

set -eu
umask 0077

PG_IMAGE="${PG_IMAGE:-postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73}"
PG_CONTAINER="${PG_CONTAINER:-}"
PG_URL="${PG_URL:-}"
PG_USER="${PG_USER:-hostgrid}"
PG_DB="${PG_DB:-hostgrid}"
DOCKER_NETWORK="${DOCKER_NETWORK:-}"
OUT_DIR="dist/backups"

usage() {
    cat <<'EOF'
Usage: backup-postgres.sh [options]

Options:
  --pg-url <url>       PostgreSQL connection URI (runs pg_dump in ephemeral PG container)
  --network <net>      Docker network name for ephemeral --pg-url client container
  --container <name>   Running PostgreSQL Docker container name (uses docker exec)
  --user <user>        Database username for --container mode (default: hostgrid)
  --db <name>          Database name for --container mode (default: hostgrid)
  --out-dir <dir>      Output directory for .dump and .sha256 (default: dist/backups)
  -h, --help           Show this help message
EOF
}

validate_ident() {
    case "$1" in
        ''|*[!A-Za-z0-9._:-]*)
            printf 'Invalid identifier for %s.\n' "$2" >&2
            exit 2
            ;;
    esac
}

require_opt_arg() {
    if [ "$1" -lt 2 ] || [ -z "${3:-}" ]; then
        printf 'Error: missing value for %s.\n' "$2" >&2
        exit 2
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --pg-url)
            require_opt_arg "$#" "$1" "${2:-}"
            PG_URL="$2"
            shift 2
            ;;
        --network)
            require_opt_arg "$#" "$1" "${2:-}"
            DOCKER_NETWORK="$2"
            shift 2
            ;;
        --container)
            require_opt_arg "$#" "$1" "${2:-}"
            PG_CONTAINER="$2"
            shift 2
            ;;
        --user)
            require_opt_arg "$#" "$1" "${2:-}"
            PG_USER="$2"
            shift 2
            ;;
        --db)
            require_opt_arg "$#" "$1" "${2:-}"
            PG_DB="$2"
            shift 2
            ;;
        --out-dir)
            require_opt_arg "$#" "$1" "${2:-}"
            OUT_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

if [ -z "$PG_URL" ] && [ -z "$PG_CONTAINER" ]; then
    printf 'Error: specify either --pg-url or --container.\n' >&2
    exit 2
fi

if [ -n "$PG_URL" ]; then
    if [ -n "$DOCKER_NETWORK" ]; then
        validate_ident "$DOCKER_NETWORK" "network"
    fi
else
    validate_ident "$PG_CONTAINER" "container"
    validate_ident "$PG_USER" "user"
    validate_ident "$PG_DB" "db"
fi

mkdir -p "$OUT_DIR"
OUT_ABS=$(CDPATH='' cd -- "$OUT_DIR" && pwd)
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
DUMP_NAME="hostgrid-${STAMP}.dump"
DUMP_PATH="$OUT_ABS/$DUMP_NAME"
TMP_DUMP="${DUMP_PATH}.tmp"

cleanup_tmp() {
    rm -f "$TMP_DUMP"
}
trap cleanup_tmp EXIT HUP INT TERM

if [ -n "$PG_URL" ]; then
    if [ -n "$DOCKER_NETWORK" ]; then
        PG_URL="$PG_URL" docker run --rm --restart=no --init --cap-drop=ALL --cpus=2 --memory=1g --pids-limit=256 --security-opt=no-new-privileges:true \
            --network "$DOCKER_NETWORK" \
            -u "$(id -u):$(id -g)" \
            -e PG_URL \
            -v "$OUT_ABS:/backup" \
            "$PG_IMAGE" sh -c 'exec pg_dump "$PG_URL" -Fc --no-owner --no-acl -f "/backup/$1"' _ "${DUMP_NAME}.tmp"
    else
        PG_URL="$PG_URL" docker run --rm --restart=no --init --cap-drop=ALL --cpus=2 --memory=1g --pids-limit=256 --security-opt=no-new-privileges:true \
            -u "$(id -u):$(id -g)" \
            -e PG_URL \
            -v "$OUT_ABS:/backup" \
            "$PG_IMAGE" sh -c 'exec pg_dump "$PG_URL" -Fc --no-owner --no-acl -f "/backup/$1"' _ "${DUMP_NAME}.tmp"
    fi
else
    docker exec "$PG_CONTAINER" pg_dump -U "$PG_USER" -d "$PG_DB" -Fc --no-owner --no-acl > "$TMP_DUMP"
fi

if [ ! -s "$TMP_DUMP" ]; then
    printf 'Error: generated dump file is empty.\n' >&2
    exit 1
fi

mv "$TMP_DUMP" "$DUMP_PATH"
chmod 0600 "$DUMP_PATH"
docker run --rm --restart=no --init --cap-drop=ALL --cpus=2 --memory=1g --pids-limit=256 --security-opt=no-new-privileges:true --network none \
    -u "$(id -u):$(id -g)" \
    -v "$OUT_ABS:/backup" \
    "$PG_IMAGE" sh -c 'cd /backup && sha256sum "$1" > "$1.sha256" && sha256sum -c "$1.sha256"' _ "$DUMP_NAME"
chmod 0600 "${DUMP_PATH}.sha256"

printf 'Backup PostgreSQL 17 completado: %s\n' "$DUMP_PATH"
