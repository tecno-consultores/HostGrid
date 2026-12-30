#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Real-distro Debian APT/DPKG offline patching & Safe Mode rollback E2E test (zero synthetic pm wrappers).

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
PY_IMAGE="${PY_IMAGE:-python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016}"
GO_IMAGE="${GO_IMAGE:-golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa}"

TMP_BASE="${HOSTGRID_PATCH_TMP_BASE:-${TMPDIR:-/tmp}}"
mkdir -p "$TMP_BASE"
TMP_DIR=$(mktemp -d "${TMP_BASE%/}/hostgrid-patch-real.XXXXXX")
chmod 0700 "$TMP_DIR"

cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64) printf 'amd64\n' ;;
        aarch64|arm64) printf 'arm64\n' ;;
        *)
            printf 'ERROR: unsupported arch %s\n' "$(uname -m)" >&2
            exit 1
            ;;
    esac
}

ARCH=$(detect_arch)

# Compile static Go test binary for real-distro updater verification (--network none)
docker run --rm --restart=no --init --network none --cpus=2 --memory=2g --pids-limit=256 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e GOCACHE=/tmp/go-build \
    -e GOMODCACHE=/tmp/go-mod \
    -e CGO_ENABLED=0 \
    -e GOOS=linux \
    -e "GOARCH=$ARCH" \
    -v "$ROOT_DIR/agent:/src:ro" \
    -v "$TMP_DIR:/out" \
    -w /src \
    "$GO_IMAGE" go test -tags=real_distro -mod=readonly -c -o /out/updater-real.test ./internal/updater

# Run real dpkg-deb + dpkg + apt-get upgrade & Safe Mode rollback inside an offline Debian container
docker run --rm --restart=no --init --network none --cpus=2 --memory=1g --pids-limit=256 \
    --security-opt=no-new-privileges:true \
    -e HOSTGRID_REAL_DEB_TEST=1 \
    -e DEBIAN_FRONTEND=noninteractive \
    -v "$TMP_DIR/updater-real.test:/usr/local/bin/updater-real.test:ro" \
    "$PY_IMAGE" /bin/sh -eu -c '
build_deb() {
    pkg="$1"
    ver="$2"
    healthy="$3"
    out_file="$4"
    stage="/tmp/pkg-${pkg}-${ver}"
    rm -rf "$stage"
    mkdir -p "$stage/DEBIAN" "$stage/usr/local/lib/hostgrid-canary" "$stage/usr/local/bin"
    cat > "$stage/DEBIAN/control" <<EOF
Package: ${pkg}
Version: ${ver}
Section: misc
Priority: optional
Architecture: all
Maintainer: HostGrid QA <qa@hostgrid.local>
Description: HostGrid real dpkg/apt canary verification package (${ver})
EOF
    printf "%s\n" "$healthy" > "$stage/usr/local/lib/hostgrid-canary/${pkg}.healthy"
    printf "#!/bin/sh\nexit 0\n" > "$stage/usr/local/bin/${pkg}-suid"
    chmod 4755 "$stage/usr/local/bin/${pkg}-suid"
    cat > "$stage/DEBIAN/postinst" <<EOF
#!/bin/sh
set -eu
rm -f "/usr/local/lib/hostgrid-canary/${pkg}.shared"
printf "%s\n" "${ver}" > "/usr/local/lib/hostgrid-canary/${pkg}.shared"
EOF
    chmod 0755 "$stage/DEBIAN/postinst"
    dpkg-deb --build --root-owner-group "$stage" "$out_file" >/dev/null
    rm -rf "$stage"
}

REPO_DIR="/tmp/local-apt-repo"
mkdir -p "$REPO_DIR" /etc/apt/sources.list.d /etc/apt/trusted.gpg.d /var/lib/hostgrid/rollback /etc/init.d

build_deb "hostgrid-canary-bad" "1.0.0" "1" "$REPO_DIR/hostgrid-canary-bad_1.0.0_all.deb"
build_deb "hostgrid-canary-bad" "2.0.0" "0" "$REPO_DIR/hostgrid-canary-bad_2.0.0_all.deb"
build_deb "hostgrid-canary-ok" "1.0.0" "1" "$REPO_DIR/hostgrid-canary-ok_1.0.0_all.deb"
build_deb "hostgrid-canary-ok" "2.0.0" "1" "$REPO_DIR/hostgrid-canary-ok_2.0.0_all.deb"

umask 0022
# Install v1.0.0 baseline packages using real dpkg
dpkg -i "$REPO_DIR/hostgrid-canary-bad_1.0.0_all.deb" "$REPO_DIR/hostgrid-canary-ok_1.0.0_all.deb" >/dev/null

# Build real local APT Packages index using Python stdlib (no extra host packages needed)
python3 - "$REPO_DIR" <<PY
import hashlib, pathlib, subprocess, sys
repo = pathlib.Path(sys.argv[1])
stanzas = []
for deb in sorted(repo.glob("*.deb")):
    ctrl = subprocess.check_output(["dpkg-deb", "-f", str(deb)], text=True).strip()
    data = deb.read_bytes()
    stanzas.append(
        f"{ctrl}\nFilename: {deb.name}\nSize: {len(data)}\n"
        f"SHA256: {hashlib.sha256(data).hexdigest()}\n"
    )
(repo / "Packages").write_text("\n".join(stanzas) + "\n", encoding="utf-8")
PY

# Configure local file:// APT repository and update local metadata offline
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
printf "deb [trusted=yes] file:%s ./\n" "$REPO_DIR" > /etc/apt/sources.list.d/hostgrid-local.list
apt-get -qq update

# Clear /var/cache/apt/archives to prove active prefetch + offline rollback works even from empty cache
rm -f /var/cache/apt/archives/*.deb

# Create real SysVinit service script reflecting package health state
cat > /etc/init.d/hostgrid-canary-svc <<'"'"'EOF'"'"'
#!/bin/sh
if [ "${1:-}" = "status" ]; then
    if [ -f /usr/local/lib/hostgrid-canary/hostgrid-canary-bad.healthy ] && \
       [ "$(cat /usr/local/lib/hostgrid-canary/hostgrid-canary-bad.healthy)" = "1" ]; then
        printf "hostgrid-canary-svc is running\n"
        exit 0
    fi
    printf "hostgrid-canary-svc is dead\n"
    exit 3
fi
exit 0
EOF
chmod 0755 /etc/init.d/hostgrid-canary-svc

umask 0022
/usr/local/bin/updater-real.test -test.v -test.run "^TestRealDebianAptUpgradeAndSafeModeRollback$"

# Verify Safe Mode rollback (hostgrid-canary-bad=1.0.0) and upgrade (hostgrid-canary-ok=2.0.0)
# preserved 4755 SUID bit and 644 postinst-created shared file permissions under umask 0022.
for spec in "hostgrid-canary-bad:1.0.0" "hostgrid-canary-ok:2.0.0"; do
    pkg="${spec%%:*}"
    want_ver="${spec#*:}"
    suid_mode="$(stat -c "%a" "/usr/local/bin/${pkg}-suid")"
    shared_mode="$(stat -c "%a" "/usr/local/lib/hostgrid-canary/${pkg}.shared")"
    shared_ver="$(cat "/usr/local/lib/hostgrid-canary/${pkg}.shared")"
    if [ "$suid_mode" != "4755" ] || [ "$shared_mode" != "644" ] || [ "$shared_ver" != "$want_ver" ]; then
        printf "ERROR: %s post-patch permissions/version mismatch: suid=%s shared=%s ver=%s (want 4755/644/%s)\n" \
            "$pkg" "$suid_mode" "$shared_mode" "$shared_ver" "$want_ver" >&2
        exit 1
    fi
done
'
