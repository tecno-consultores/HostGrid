#!/bin/sh
# HostGrid native .deb and .rpm packager (executed inside rootless Docker container).

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
VERSION="0.3.2"
OUT_DIR="$ROOT_DIR/dist/packages"

require_opt_arg() {
    if [ "$1" -lt 2 ] || [ -z "${3:-}" ]; then
        printf 'Error: missing value for %s.\n' "$2" >&2
        exit 2
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            require_opt_arg "$#" "$1" "${2:-}"
            VERSION="$2"
            shift 2
            ;;
        --out-dir)
            require_opt_arg "$#" "$1" "${2:-}"
            OUT_DIR="$2"
            shift 2
            ;;
        -h|--help)
            printf 'Usage: build_linux_packages.sh [--version <ver>] [--out-dir <dir>]\n'
            exit 0
            ;;
        *)
            printf 'Unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

case "$VERSION" in
    *[!a-zA-Z0-9._-]*)
        printf 'Invalid version string: %s\n' "$VERSION" >&2
        exit 2
        ;;
esac

WORK=$(mktemp -d /tmp/hostgrid-pkg.XXXXXX)
cleanup() {
    rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$OUT_DIR"

map_deb_arch() {
    case "$1" in
        amd64) printf 'amd64\n' ;;
        arm64) printf 'arm64\n' ;;
        386) printf 'i386\n' ;;
        *) return 1 ;;
    esac
}

map_rpm_arch() {
    case "$1" in
        amd64) printf 'x86_64\n' ;;
        arm64) printf 'aarch64\n' ;;
        386) printf 'i686\n' ;;
        *) return 1 ;;
    esac
}

write_agent_postinst() {
    cat <<'EOF' > "$1"
#!/bin/sh
set -e
mkdir -p /etc/hostgrid /opt/hostgrid/tools
chmod 0700 /etc/hostgrid /opt/hostgrid/tools
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
EOF
}

write_service_prerm() {
    svc_name="$1"
    out_file="$2"
    cat <<EOF > "$out_file"
#!/bin/sh
set -e
if [ "\${1:-}" = "remove" ] || [ "\${1:-}" = "deconfigure" ]; then
    if [ -d "\${HOSTGRID_SYSTEMD_RUN_DIR:-/run/systemd/system}" ] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop "${svc_name}.service" >/dev/null 2>&1 || true
        systemctl disable "${svc_name}.service" >/dev/null 2>&1 || true
    elif [ -x "/etc/init.d/${svc_name}" ]; then
        "/etc/init.d/${svc_name}" stop >/dev/null 2>&1 || true
    fi
fi
EOF
}

write_service_postrm() {
    cat <<'EOF' > "$1"
#!/bin/sh
set -e
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
EOF
}

write_relay_postinst() {
    cat <<'EOF' > "$1"
#!/bin/sh
set -e
if ! getent group hostgrid >/dev/null 2>&1; then
    if command -v groupadd >/dev/null 2>&1; then
        groupadd --system hostgrid
    elif command -v addgroup >/dev/null 2>&1; then
        addgroup --system hostgrid
    fi
fi
if ! id -u hostgrid >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
        useradd --system -g hostgrid --no-create-home --home-dir /nonexistent --shell /sbin/nologin hostgrid
    elif command -v adduser >/dev/null 2>&1; then
        if getent group hostgrid >/dev/null 2>&1; then
            adduser --system --ingroup hostgrid --no-create-home --shell /sbin/nologin hostgrid
        else
            adduser --system --group --no-create-home --shell /sbin/nologin hostgrid
        fi
    fi
fi
mkdir -p /etc/hostgrid /var/cache/hostgrid-relay
chown root:hostgrid /etc/hostgrid
chmod 0750 /etc/hostgrid
if [ ! -e /etc/hostgrid/relay.env ] && [ -f /etc/hostgrid/relay.env.example ]; then
    cp /etc/hostgrid/relay.env.example /etc/hostgrid/relay.env
    chown root:hostgrid /etc/hostgrid/relay.env
    chmod 0640 /etc/hostgrid/relay.env
fi
chown hostgrid:hostgrid /var/cache/hostgrid-relay
chmod 0700 /var/cache/hostgrid-relay
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
EOF
}

build_deb_package() {
    pkg_name="$1"
    go_arch="$2"
    bin_path="$3"
    deb_arch=$(map_deb_arch "$go_arch")
    stage="$WORK/deb-${pkg_name}-${deb_arch}"
    rm -rf "$stage"
    mkdir -p "$stage/DEBIAN" "$stage/usr/local/bin" "$stage/etc/systemd/system"

    cp "$bin_path" "$stage/usr/local/bin/$pkg_name"
    chmod 0755 "$stage/usr/local/bin/$pkg_name"

    if [ "$pkg_name" = "hostgrid-agent" ]; then
        cp "$ROOT_DIR/deploy/systemd/hostgrid-agent.service" "$stage/etc/systemd/system/hostgrid-agent.service"
        chmod 0644 "$stage/etc/systemd/system/hostgrid-agent.service"
        mkdir -p "$stage/etc/init.d" "$stage/etc/logrotate.d"
        cp "$ROOT_DIR/deploy/sysvinit/hostgrid-agent" "$stage/etc/init.d/hostgrid-agent"
        chmod 0755 "$stage/etc/init.d/hostgrid-agent"
        cp "$ROOT_DIR/deploy/logrotate/hostgrid-agent" "$stage/etc/logrotate.d/hostgrid-agent"
        chmod 0644 "$stage/etc/logrotate.d/hostgrid-agent"
        cat <<'EOF' > "$stage/DEBIAN/conffiles"
/etc/systemd/system/hostgrid-agent.service
/etc/init.d/hostgrid-agent
/etc/logrotate.d/hostgrid-agent
EOF
        write_agent_postinst "$stage/DEBIAN/postinst"
        desc="HostGrid offline-first Linux security posture and governed patching agent"
    else
        cp "$ROOT_DIR/deploy/systemd/hostgrid-relay.service" "$stage/etc/systemd/system/hostgrid-relay.service"
        chmod 0644 "$stage/etc/systemd/system/hostgrid-relay.service"
        mkdir -p "$stage/etc/hostgrid"
        cp "$ROOT_DIR/deploy/systemd/relay.env.example" "$stage/etc/hostgrid/relay.env.example"
        chmod 0640 "$stage/etc/hostgrid/relay.env.example"
        cat <<'EOF' > "$stage/DEBIAN/conffiles"
/etc/systemd/system/hostgrid-relay.service
/etc/hostgrid/relay.env.example
EOF
        write_relay_postinst "$stage/DEBIAN/postinst"
        desc="HostGrid DMZ TLS 1.3/mTLS forwarding relay with signed bundle cache"
    fi
    write_service_prerm "$pkg_name" "$stage/DEBIAN/prerm"
    write_service_postrm "$stage/DEBIAN/postrm"
    chmod 0755 "$stage/DEBIAN/postinst" "$stage/DEBIAN/prerm" "$stage/DEBIAN/postrm"

    cat <<EOF > "$stage/DEBIAN/control"
Package: $pkg_name
Version: $VERSION
Section: admin
Priority: optional
Architecture: $deb_arch
Maintainer: HostGrid Security <soporte@tecnoconsultores.net>
Description: $desc
 Static CGO_ENABLED=0 binary and hardened init units for HostGrid.
EOF

    deb_out="$OUT_DIR/${pkg_name}_${VERSION}_${deb_arch}.deb"
    dpkg-deb --root-owner-group -Zgzip --build "$stage" "$deb_out" >/dev/null
    dpkg-deb --info "$deb_out" >/dev/null
    dpkg-deb --contents "$deb_out" >/dev/null
}

build_rpm_package() {
    pkg_name="$1"
    go_arch="$2"
    bin_path="$3"
    rpm_arch=$(map_rpm_arch "$go_arch")
    rpm_top="$WORK/rpm-${pkg_name}-${rpm_arch}"
    spec_file="$rpm_top/SPECS/${pkg_name}.spec"
    src_dir="$rpm_top/SOURCES"
    rm -rf "$rpm_top"
    mkdir -p "$rpm_top/BUILD" "$rpm_top/RPMS" "$rpm_top/SOURCES" "$rpm_top/SPECS" "$rpm_top/SRPMS" "$rpm_top/TMP"

    cp "$bin_path" "$src_dir/$pkg_name"

    if [ "$pkg_name" = "hostgrid-agent" ]; then
        cp "$ROOT_DIR/deploy/systemd/hostgrid-agent.service" "$src_dir/hostgrid-agent.service"
        cp "$ROOT_DIR/deploy/sysvinit/hostgrid-agent" "$src_dir/hostgrid-agent.init"
        cp "$ROOT_DIR/deploy/logrotate/hostgrid-agent" "$src_dir/hostgrid-agent.logrotate"
        summary="HostGrid offline-first Linux security posture and governed patching agent"
        install_extra="install -D -m 0644 %{SOURCE1} %{buildroot}/etc/systemd/system/hostgrid-agent.service
install -D -m 0755 %{SOURCE2} %{buildroot}/etc/init.d/hostgrid-agent
install -D -m 0644 %{SOURCE3} %{buildroot}/etc/logrotate.d/hostgrid-agent"
        files_block="/usr/local/bin/hostgrid-agent
%config(noreplace) /etc/systemd/system/hostgrid-agent.service
%config(noreplace) /etc/init.d/hostgrid-agent
%config(noreplace) /etc/logrotate.d/hostgrid-agent"
        post_block="mkdir -p /etc/hostgrid /opt/hostgrid/tools
chmod 0700 /etc/hostgrid /opt/hostgrid/tools
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi"
        sources_extra="Source1: hostgrid-agent.service
Source2: hostgrid-agent.init
Source3: hostgrid-agent.logrotate"
    else
        cp "$ROOT_DIR/deploy/systemd/hostgrid-relay.service" "$src_dir/hostgrid-relay.service"
        cp "$ROOT_DIR/deploy/systemd/relay.env.example" "$src_dir/relay.env.example"
        summary="HostGrid DMZ TLS 1.3/mTLS forwarding relay with signed bundle cache"
        install_extra="install -D -m 0644 %{SOURCE1} %{buildroot}/etc/systemd/system/hostgrid-relay.service
install -D -m 0640 %{SOURCE2} %{buildroot}/etc/hostgrid/relay.env.example"
        files_block="/usr/local/bin/hostgrid-relay
%config(noreplace) /etc/systemd/system/hostgrid-relay.service
%config(noreplace) /etc/hostgrid/relay.env.example"
        post_block="if ! getent group hostgrid >/dev/null 2>&1; then
    if command -v groupadd >/dev/null 2>&1; then
        groupadd --system hostgrid
    elif command -v addgroup >/dev/null 2>&1; then
        addgroup --system hostgrid
    fi
fi
if ! id -u hostgrid >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
        useradd --system -g hostgrid --no-create-home --home-dir /nonexistent --shell /sbin/nologin hostgrid
    elif command -v adduser >/dev/null 2>&1; then
        if getent group hostgrid >/dev/null 2>&1; then
            adduser --system --ingroup hostgrid --no-create-home --shell /sbin/nologin hostgrid
        else
            adduser --system --group --no-create-home --shell /sbin/nologin hostgrid
        fi
    fi
fi
mkdir -p /etc/hostgrid /var/cache/hostgrid-relay
chown root:hostgrid /etc/hostgrid
chmod 0750 /etc/hostgrid
if [ ! -e /etc/hostgrid/relay.env ] && [ -f /etc/hostgrid/relay.env.example ]; then
    cp /etc/hostgrid/relay.env.example /etc/hostgrid/relay.env
    chown root:hostgrid /etc/hostgrid/relay.env
    chmod 0640 /etc/hostgrid/relay.env
fi
chown hostgrid:hostgrid /var/cache/hostgrid-relay
chmod 0700 /var/cache/hostgrid-relay
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi"
        sources_extra="Source1: hostgrid-relay.service
Source2: relay.env.example"
    fi

    cat <<EOF > "$spec_file"
%define _binary_payload w6.gzdio
%define _source_payload w6.gzdio
%define debug_package %{nil}
%define _build_id_links none
%define __os_install_post %{nil}
AutoReqProv: no

Name: $pkg_name
Version: $VERSION
Release: 1
Summary: $summary
License: GPL-3.0-only
Source0: $pkg_name
$sources_extra

%description
Static CGO_ENABLED=0 binary and hardened service units for HostGrid.

%install
rm -rf %{buildroot}
install -D -m 0755 %{SOURCE0} %{buildroot}/usr/local/bin/$pkg_name
$install_extra

%post
$post_block

%preun
if [ "\$1" -eq 0 ]; then
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop "${pkg_name}.service" >/dev/null 2>&1 || true
        systemctl disable "${pkg_name}.service" >/dev/null 2>&1 || true
    elif [ -x "/etc/init.d/${pkg_name}" ]; then
        "/etc/init.d/${pkg_name}" stop >/dev/null 2>&1 || true
    fi
fi

%postun
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

%files
$files_block
EOF

    rpmbuild -bb \
        --target "${rpm_arch}-linux" \
        --define "_topdir $rpm_top" \
        --define "_tmppath $rpm_top/TMP" \
        "$spec_file" >/dev/null

    built_rpm="$rpm_top/RPMS/${rpm_arch}/${pkg_name}-${VERSION}-1.${rpm_arch}.rpm"
    if [ ! -f "$built_rpm" ]; then
        printf 'Expected RPM artifact missing: %s\n' "$built_rpm" >&2
        exit 1
    fi
    rpm_out="$OUT_DIR/${pkg_name}-${VERSION}-1.${rpm_arch}.rpm"
    cp "$built_rpm" "$rpm_out"
    rpm -qpi --nosignature "$rpm_out" >/dev/null
    rpm -qpl --nosignature "$rpm_out" >/dev/null
}

rm -f "$OUT_DIR"/*.deb "$OUT_DIR"/*.rpm "$OUT_DIR/SHA256SUMS"

for arch in amd64 arm64 386; do
    agent_bin="$ROOT_DIR/dist/agent/hostgrid-agent-linux-$arch"
    if [ ! -f "$agent_bin" ]; then
        printf 'Missing agent binary: %s\n' "$agent_bin" >&2
        exit 1
    fi
    build_deb_package hostgrid-agent "$arch" "$agent_bin"
    build_rpm_package hostgrid-agent "$arch" "$agent_bin"
done

for arch in amd64 arm64; do
    relay_bin="$ROOT_DIR/dist/relay/hostgrid-relay-linux-$arch"
    if [ ! -f "$relay_bin" ]; then
        printf 'Missing relay binary: %s\n' "$relay_bin" >&2
        exit 1
    fi
    build_deb_package hostgrid-relay "$arch" "$relay_bin"
    build_rpm_package hostgrid-relay "$arch" "$relay_bin"
done

(
    cd "$OUT_DIR"
    sha256sum ./*.deb ./*.rpm > SHA256SUMS
)
printf 'Built and verified HostGrid .deb and .rpm packages in %s\n' "$OUT_DIR"
