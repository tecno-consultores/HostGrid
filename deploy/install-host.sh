#!/bin/sh
# HostGrid Linux Host Installer for hostgrid-agent and hostgrid-relay.
# Installs static binaries, hardened directories, and systemd or SysVinit service units.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROLE=""
BINARY=""
INIT_MODE="auto"
PREFIX="/usr/local"
DESTDIR=""
DRY_RUN=0
GROUP_FILE="${HOSTGRID_GROUP_FILE:-/etc/group}"

usage() {
    cat <<'EOF'
Usage: install-host.sh --role <agent|relay> --binary <path> [options]

Options:
  --role <agent|relay>          Target component role (required)
  --binary <path>               Path to compiled static binary (required)
  --init <auto|systemd|sysvinit|none>  Init system integration (default: auto)
  --prefix <dir>                Installation prefix (default: /usr/local)
  --destdir <dir>               Stage installation under root directory (allows non-root testing)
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
    if ! getent group hostgrid >/dev/null 2>&1; then
        if command -v groupadd >/dev/null 2>&1; then
            run_cmd groupadd --system hostgrid
        elif command -v addgroup >/dev/null 2>&1; then
            if addgroup --help 2>&1 | grep -Fq -- '--system'; then
                run_cmd addgroup --system hostgrid
            else
                run_cmd addgroup -S hostgrid
            fi
        fi
    fi
    if id -u hostgrid >/dev/null 2>&1; then
        return 0
    fi
    if command -v useradd >/dev/null 2>&1; then
        run_cmd useradd --system -g hostgrid --no-create-home --home-dir /nonexistent --shell /sbin/nologin hostgrid
    elif command -v adduser >/dev/null 2>&1; then
        if adduser --help 2>&1 | grep -Fq -- '--system'; then
            if getent group hostgrid >/dev/null 2>&1; then
                run_cmd adduser --system --ingroup hostgrid --no-create-home --shell /sbin/nologin hostgrid
            else
                run_cmd adduser --system --group --no-create-home --shell /sbin/nologin hostgrid
            fi
        else
            if getent group hostgrid >/dev/null 2>&1; then
                run_cmd adduser -S -G hostgrid -H -D -s /sbin/nologin hostgrid
            else
                run_cmd adduser -S -H -D -s /sbin/nologin hostgrid
            fi
        fi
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
        --destdir)
            require_opt_arg "$#" "$1" "${2:-}"
            DESTDIR="$2"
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

if [ "$DRY_RUN" -ne 1 ] && [ -z "$DESTDIR" ] && [ "$(id -u)" -ne 0 ]; then
    printf 'Error: installation requires root privileges (or use --dry-run / --destdir).\n' >&2
    exit 1
fi

install_unit_with_bin_dir() {
    src_file="$1"
    dst_file="$2"
    mode="$3"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] install %s -> %s (mode=%s, bin_dir=%s)\n' "$src_file" "$dst_file" "$mode" "$BIN_DIR"
        return 0
    fi
    sed "s|/usr/local/bin/hostgrid-|${BIN_DIR}/hostgrid-|g" "$src_file" > "$dst_file"
    chmod "$mode" "$dst_file"
}

RESOLVED_INIT=$(detect_init)
BIN_DIR="${PREFIX%/}/bin"
STAGE_BIN_DIR="${DESTDIR}${BIN_DIR}"
STAGE_ETC="${DESTDIR}/etc/hostgrid"
STAGE_TOOLS="${DESTDIR}/opt/hostgrid/tools"
STAGE_SYSTEMD="${DESTDIR}/etc/systemd/system"
STAGE_INITD="${DESTDIR}/etc/init.d"
STAGE_LOGROTATE="${DESTDIR}/etc/logrotate.d"
STAGE_RELAY_CACHE="${DESTDIR}/var/cache/hostgrid-relay"
run_cmd mkdir -p "$STAGE_BIN_DIR"

hostgrid_group_exists() {
    getent group hostgrid >/dev/null 2>&1 || grep -q '^hostgrid:' "$GROUP_FILE" 2>/dev/null
}

if [ "$ROLE" = "agent" ]; then
    run_cmd mkdir -p "$STAGE_ETC" "$STAGE_TOOLS"
    run_cmd chmod 0700 "$STAGE_TOOLS"
    if hostgrid_group_exists; then
        if [ -z "$DESTDIR" ]; then
            run_cmd chown root:hostgrid "$STAGE_ETC"
        fi
        run_cmd chmod 0750 "$STAGE_ETC"
    else
        run_cmd chmod 0700 "$STAGE_ETC"
    fi
    run_cmd cp "$BINARY" "$STAGE_BIN_DIR/hostgrid-agent"
    run_cmd chmod 0755 "$STAGE_BIN_DIR/hostgrid-agent"

    case "$RESOLVED_INIT" in
        systemd)
            run_cmd mkdir -p "$STAGE_SYSTEMD"
            install_unit_with_bin_dir "$SCRIPT_DIR/systemd/hostgrid-agent.service" "$STAGE_SYSTEMD/hostgrid-agent.service" 0644
            if [ -z "$DESTDIR" ] && command -v systemctl >/dev/null 2>&1; then
                run_cmd systemctl daemon-reload
            fi
            ;;
        sysvinit)
            run_cmd mkdir -p "$STAGE_INITD" "$STAGE_LOGROTATE"
            install_unit_with_bin_dir "$SCRIPT_DIR/sysvinit/hostgrid-agent" "$STAGE_INITD/hostgrid-agent" 0755
            if [ -f "$SCRIPT_DIR/logrotate/hostgrid-agent" ]; then
                run_cmd cp "$SCRIPT_DIR/logrotate/hostgrid-agent" "$STAGE_LOGROTATE/hostgrid-agent"
                run_cmd chmod 0644 "$STAGE_LOGROTATE/hostgrid-agent"
            fi
            ;;
        none)
            printf 'Skipping init script installation (--init none).\n'
            ;;
    esac
    printf 'HostGrid agent installation complete (init=%s, binary=%s/hostgrid-agent).\n' "$RESOLVED_INIT" "$BIN_DIR"
    exit 0
fi

# Relay role
if [ -z "$DESTDIR" ]; then
    ensure_relay_user
fi
run_cmd mkdir -p "$STAGE_ETC" "$STAGE_RELAY_CACHE"
run_cmd chmod 0750 "$STAGE_ETC"
run_cmd chmod 0700 "$STAGE_RELAY_CACHE"
if [ -z "$DESTDIR" ]; then
    run_cmd chown root:hostgrid "$STAGE_ETC"
    run_cmd chown hostgrid:hostgrid "$STAGE_RELAY_CACHE"
fi
run_cmd cp "$BINARY" "$STAGE_BIN_DIR/hostgrid-relay"
run_cmd chmod 0755 "$STAGE_BIN_DIR/hostgrid-relay"

if [ ! -e "$STAGE_ETC/relay.env.example" ]; then
    run_cmd cp "$SCRIPT_DIR/systemd/relay.env.example" "$STAGE_ETC/relay.env.example"
    run_cmd chmod 0640 "$STAGE_ETC/relay.env.example"
    if [ -z "$DESTDIR" ]; then
        run_cmd chown root:hostgrid "$STAGE_ETC/relay.env.example"
    fi
fi

if [ ! -e "$STAGE_ETC/relay.env" ]; then
    run_cmd cp "$SCRIPT_DIR/systemd/relay.env.example" "$STAGE_ETC/relay.env"
    run_cmd chmod 0640 "$STAGE_ETC/relay.env"
    if [ -z "$DESTDIR" ]; then
        run_cmd chown root:hostgrid "$STAGE_ETC/relay.env"
    fi
fi

case "$RESOLVED_INIT" in
    systemd)
        run_cmd mkdir -p "$STAGE_SYSTEMD"
        install_unit_with_bin_dir "$SCRIPT_DIR/systemd/hostgrid-relay.service" "$STAGE_SYSTEMD/hostgrid-relay.service" 0644
        if [ -z "$DESTDIR" ] && command -v systemctl >/dev/null 2>&1; then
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
