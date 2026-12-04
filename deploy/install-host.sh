#!/bin/sh
# HostGrid Linux Host Installer for hostgrid-agent and hostgrid-relay.
# Installs static binaries, hardened directories, and systemd or SysVinit service units.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROLE=""
BINARY=""
INIT_MODE="auto"
PREFIX="/usr/local"
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: install-host.sh --role <agent|relay> --binary <path> [options]

Options:
  --role <agent|relay>          Target component role (required)
  --binary <path>               Path to compiled static binary (required)
  --init <auto|systemd|sysvinit|none>  Init system integration (default: auto)
  --prefix <dir>                Installation prefix (default: /usr/local)
  --dry-run                     Print actions without modifying the host
  -h, --help                    Show this help message
EOF
}

run_cmd() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run]'
        for arg in "$@"; do
            printf ' %s' "$arg"
        done
        printf '\n'
        return 0
    fi
    "$@"
}

detect_init() {
    if [ "$INIT_MODE" != "auto" ]; then
        printf '%s\n' "$INIT_MODE"
        return 0
    fi
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        printf 'systemd\n'
        return 0
    fi
    if [ -d /etc/init.d ]; then
        printf 'sysvinit\n'
        return 0
    fi
    printf 'none\n'
}

ensure_relay_user() {
    if id -u hostgrid >/dev/null 2>&1; then
        return 0
    fi
    if command -v useradd >/dev/null 2>&1; then
        run_cmd useradd --system --no-create-home --home-dir /nonexistent --shell /sbin/nologin hostgrid
    elif command -v adduser >/dev/null 2>&1; then
        run_cmd adduser --system --no-create-home --shell /sbin/nologin hostgrid
    else
        printf 'Error: neither useradd nor adduser is available to create user hostgrid.\n' >&2
        exit 1
    fi
}

require_opt_arg() {
    if [ "$1" -lt 2 ] || [ -z "${3:-}" ]; then
        printf 'Error: missing value for %s.\n' "$2" >&2
        exit 2
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --role)
            require_opt_arg "$#" "$1" "${2:-}"
            ROLE="$2"
            shift 2
            ;;
        --binary)
            require_opt_arg "$#" "$1" "${2:-}"
            BINARY="$2"
            shift 2
            ;;
        --init)
            require_opt_arg "$#" "$1" "${2:-}"
            INIT_MODE="$2"
            shift 2
            ;;
        --prefix)
            require_opt_arg "$#" "$1" "${2:-}"
            PREFIX="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Error: unknown argument %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$ROLE" in
    agent|relay) ;;
    *)
        printf 'Error: --role must be "agent" or "relay".\n' >&2
        usage >&2
        exit 2
        ;;
esac

case "$INIT_MODE" in
    auto|systemd|sysvinit|none) ;;
    *)
        printf 'Error: --init must be auto, systemd, sysvinit, or none.\n' >&2
        exit 2
        ;;
esac

if [ -z "$BINARY" ] || [ ! -f "$BINARY" ] || [ ! -r "$BINARY" ]; then
    printf 'Error: --binary must point to a readable regular file.\n' >&2
    exit 1
fi

if [ "$DRY_RUN" -ne 1 ] && [ "$(id -u)" -ne 0 ]; then
    printf 'Error: installation requires root privileges (or use --dry-run).\n' >&2
    exit 1
fi

RESOLVED_INIT=$(detect_init)
BIN_DIR="$PREFIX/bin"
run_cmd mkdir -p "$BIN_DIR"

if [ "$ROLE" = "agent" ]; then
    run_cmd mkdir -p /etc/hostgrid /opt/hostgrid/tools
    run_cmd chmod 0700 /etc/hostgrid /opt/hostgrid/tools
    run_cmd cp "$BINARY" "$BIN_DIR/hostgrid-agent"
    run_cmd chmod 0755 "$BIN_DIR/hostgrid-agent"

    case "$RESOLVED_INIT" in
        systemd)
            run_cmd mkdir -p /etc/systemd/system
            run_cmd cp "$SCRIPT_DIR/systemd/hostgrid-agent.service" /etc/systemd/system/hostgrid-agent.service
            run_cmd chmod 0644 /etc/systemd/system/hostgrid-agent.service
            if command -v systemctl >/dev/null 2>&1; then
                run_cmd systemctl daemon-reload
            fi
            ;;
        sysvinit)
            run_cmd cp "$SCRIPT_DIR/sysvinit/hostgrid-agent" /etc/init.d/hostgrid-agent
            run_cmd chmod 0755 /etc/init.d/hostgrid-agent
            ;;
        none)
            printf 'Skipping init script installation (--init none).\n'
            ;;
    esac
    printf 'HostGrid agent installation complete (init=%s, binary=%s/hostgrid-agent).\n' "$RESOLVED_INIT" "$BIN_DIR"
    exit 0
fi

# Relay role
ensure_relay_user
run_cmd mkdir -p /etc/hostgrid /var/cache/hostgrid-relay
run_cmd chmod 0750 /etc/hostgrid
run_cmd chmod 0700 /var/cache/hostgrid-relay
run_cmd chown hostgrid:hostgrid /var/cache/hostgrid-relay
run_cmd cp "$BINARY" "$BIN_DIR/hostgrid-relay"
run_cmd chmod 0755 "$BIN_DIR/hostgrid-relay"

if [ ! -e /etc/hostgrid/relay.env.example ]; then
    run_cmd cp "$SCRIPT_DIR/systemd/relay.env.example" /etc/hostgrid/relay.env.example
    run_cmd chmod 0640 /etc/hostgrid/relay.env.example
fi

case "$RESOLVED_INIT" in
    systemd)
        run_cmd mkdir -p /etc/systemd/system
        run_cmd cp "$SCRIPT_DIR/systemd/hostgrid-relay.service" /etc/systemd/system/hostgrid-relay.service
        run_cmd chmod 0644 /etc/systemd/system/hostgrid-relay.service
        if command -v systemctl >/dev/null 2>&1; then
            run_cmd systemctl daemon-reload
        fi
        ;;
    sysvinit)
        printf 'Warning: no SysVinit script provided for relay; use systemd or foreground execution.\n' >&2
        ;;
    none)
        printf 'Skipping init script installation (--init none).\n'
        ;;
esac

printf 'HostGrid relay installation complete (init=%s, binary=%s/hostgrid-relay).\n' "$RESOLVED_INIT" "$BIN_DIR"
