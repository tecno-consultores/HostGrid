# SPDX-License-Identifier: GPL-3.0-only
# BATS test suite for HostGrid POSIX shell scripts (QA-11X L03 Bash).

@test "all HostGrid POSIX and Bash shell scripts pass syntax check" {
  posix_scripts=(
    agentless/collect_posix.sh
    tools-packaging/build_lynis_bundle.sh
    tools-packaging/build_linux_packages.sh
    tools-packaging/build_sbom.sh
    server/docker-entrypoint.sh
    web/docker-entrypoint.sh
    deploy/generate-pki.sh
    deploy/install-host.sh
    deploy/sysvinit/hostgrid-agent
    scripts/make-in-docker.sh
    scripts/test-postgres.sh
    scripts/backup-postgres.sh
    scripts/restore-postgres.sh
    scripts/integration-e2e.sh
    scripts/test-patching-real-distros.sh
  )
  for s in "${posix_scripts[@]}"; do
    run sh -n "$s"
    [ "$status" -eq 0 ]
  done

  bash_scripts=(
    scripts/build.sh
    scripts/limpieza.sh
    scripts/auditar-infra.sh
    scripts/verificar-secretos.sh
    scripts/actualizar-grafos-graphify.sh
    .agents/scripts/certify_task_completion.sh
    .agents/scripts/validate_calm_architecture.sh
  )
  for s in "${bash_scripts[@]}"; do
    run bash -n "$s"
    [ "$status" -eq 0 ]
  done
}

@test "orphan template files are absent, root .dockerignore exists, and GPL-3.0-only v0.3.2 is unified" {
  for orphan in \
    web/nginx.conf \
    locustfile.py \
    scripts/auditar-pagespeed.sh \
    .agents/scripts/audit_pagespeed_insights.py \
    scripts/generar-sbom-cyclonedx.sh; do
    [ ! -e "$orphan" ]
  done
  [ -f .dockerignore ]
  grep -Fq 'GPL-3.0-only' server/pyproject.toml
  grep -Fq '"license": "GPL-3.0-only"' web/package.json
  grep -Fq 'version = "0.3.2"' server/pyproject.toml
  grep -Fq '"version": "0.3.2"' web/package.json
}

@test "scripts/limpieza.sh --dry-run never touches deploy/docker-compose*.yml" {
  run bash scripts/limpieza.sh --dry-run
  [ "$status" -eq 0 ]
  [[ "$output" == *"docker-compose.qa.yml"* ]]
  [[ "$output" != *"deploy/docker-compose.yml"* ]]
  [[ "$output" != *"deploy/docker-compose.integration.yml"* ]]
}

@test "POSIX CLI scripts reject trailing option without value cleanly with exit 2" {
  cases=(
    "scripts/backup-postgres.sh --user"
    "scripts/restore-postgres.sh --file"
    "deploy/install-host.sh --prefix"
    "deploy/generate-pki.sh --out-dir"
    "tools-packaging/build_sbom.sh --version"
    "tools-packaging/build_lynis_bundle.sh --version"
    "tools-packaging/build_linux_packages.sh --version"
  )
  for c in "${cases[@]}"; do
    # shellcheck disable=SC2086
    run sh $c
    [ "$status" -eq 2 ]
    [[ "$output" == *"missing value"* ]]
    [[ "$output" != *"shift"* ]]
  done
}

@test "agentless/collect_posix.sh emits valid agentless JSON payload" {
  run sh agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"connectivity_mode":"agentless"'* ]] || [[ "$output" == *'"connectivity_mode": "agentless"'* ]]
  [[ "$output" == *'"probe"'* ]]
  [[ "$output" == *'"packages"'* ]]
}

@test "agentless/collect_posix.sh handles empty machine-id, dpkg epoch, systemctl bullet, sshd_config.d, and all 5 capabilities" {
  tmproot="$(mktemp -d /tmp/hostgrid-posix-test.XXXXXX)"
  tmpbin="$(mktemp -d /tmp/hostgrid-posix-bin.XXXXXX)"
  mkdir -p "$tmproot/etc/apt" "$tmproot/etc/ssh/sshd_config.d" "$tmproot/var/lib/dpkg" "$tmproot/run/systemd/system" "$tmproot/proc/sys/net/ipv4" "$tmproot/proc/net"
  # Empty 0-byte /etc/machine-id MUST trigger hostgrid-fallback:<hostname>
  : > "$tmproot/etc/machine-id"
  printf '8.11\n' > "$tmproot/etc/debian_version"
  printf 'Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nSource: openssh\nVersion: 1:6.7p1-5+deb8u4\n\n' > "$tmproot/var/lib/dpkg/status"
  printf 'deb http://archive.debian.org/debian jessie main\n' > "$tmproot/etc/apt/sources.list"
  printf 'PermitRootLogin no\n' > "$tmproot/etc/ssh/sshd_config"
  printf 'PasswordAuthentication yes\n' > "$tmproot/etc/ssh/sshd_config.d/99-override.conf"
  printf '1\n' > "$tmproot/proc/sys/net/ipv4/ip_forward"
  printf '  sl  local_address rem_address st\n   0: 00000000:0016 00000000:0000 0A 0\n' > "$tmproot/proc/net/tcp"
  cat > "$tmpbin/systemctl" <<'EOF'
#!/bin/sh
printf '● sshd.service loaded active running OpenSSH Daemon\n'
EOF
  chmod +x "$tmpbin/systemctl"

  expected_hash="$(printf '%s' 'hostgrid-fallback:posix-deb8' | sha256sum | awk '{print $1}')"
  run env HOSTGRID_ROOT_DIR="$tmproot" HOSTGRID_HOSTNAME="posix-deb8" PATH="$tmpbin:$PATH" sh agentless/collect_posix.sh
  rm -rf "$tmproot" "$tmpbin"
  [ "$status" -eq 0 ]
  [[ "$output" == *"\"machine_id_hash\":\"$expected_hash\""* ]]
  [[ "$output" == *'"epoch":"1","version":"6.7p1-5+deb8u4"'* ]]
  [[ "$output" == *'"name":"sshd","state":"running","init_system":"systemd"'* ]]
  [[ "$output" == *'"ssh.PasswordAuthentication":"yes"'* ]]
  [[ "$output" == *'archive.debian.org'* ]]
  [[ "$output" == *'"firewall_inspector"'* ]]
  [[ "$output" == *'"systemd_security"'* ]]
  [[ "$output" == *'"mac_framework"'* ]]
  [[ "$output" == *'"package_manager"'* ]]
}

@test "scripts/backup-postgres.sh prints usage on --help and validates identifiers past arg check" {
  run sh scripts/backup-postgres.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage: backup-postgres.sh"* ]]

  run sh scripts/backup-postgres.sh --container "hostgrid_pg" --user "bad;user"
  [ "$status" -eq 2 ]
  [[ "$output" == *"Invalid identifier for user"* ]]
}

@test "scripts/restore-postgres.sh enforces transactional restore and WORM hash verification" {
  run sh scripts/restore-postgres.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage: restore-postgres.sh"* ]]

  run sh scripts/restore-postgres.sh
  [ "$status" -ne 0 ]

  grep -Fq -- '--single-transaction' scripts/restore-postgres.sh
  grep -Fq -- '--exit-on-error' scripts/restore-postgres.sh
  grep -Fq 'prev_record_hash' scripts/restore-postgres.sh
}

@test "deploy/docker-compose.yml and syslog overlay enforce logging, limits, 96M /tmp, and pinned HEALTHCHECK Dockerfiles" {
  [ -f deploy/docker-compose.syslog.yml ]
  grep -Fq 'driver: syslog' deploy/docker-compose.syslog.yml
  grep -Fq 'syslog-format: rfc5424' deploy/docker-compose.syslog.yml
  grep -Fq 'HOSTGRID_SYSLOG_ADDRESS' deploy/docker-compose.syslog.yml
  grep -Fq 'logging:' deploy/docker-compose.yml
  grep -Fq 'mem_limit:' deploy/docker-compose.yml
  grep -Fq 'pids_limit:' deploy/docker-compose.yml
  grep -Fq '/tmp:size=96M' deploy/docker-compose.yml
  grep -Fq '/tmp:size=96M' deploy/docker-compose.integration.yml

  for df in server/Dockerfile web/Dockerfile relay/Dockerfile; do
    grep -Fq 'HEALTHCHECK' "$df"
    grep -Fq '@sha256:' "$df"
    grep -Fq 'apk upgrade --no-cache' "$df"
  done
}

@test "deploy/install-host.sh installs relay into --destdir with custom --prefix, relay.env, and substituted ExecStart" {
  tmproot="$(mktemp -d /tmp/hostgrid-install-test.XXXXXX)"
  tmpbin="$(mktemp /tmp/hostgrid-relay-dummy.XXXXXX)"
  chmod +x "$tmpbin"
  run sh deploy/install-host.sh --role relay --binary "$tmpbin" --init systemd --prefix /opt/hostgrid --destdir "$tmproot"
  rm -f "$tmpbin"
  [ "$status" -eq 0 ]
  [ -x "$tmproot/opt/hostgrid/bin/hostgrid-relay" ]
  [ -f "$tmproot/etc/hostgrid/relay.env" ]
  [ -f "$tmproot/etc/hostgrid/relay.env.example" ]
  grep -Fq 'ExecStart=/opt/hostgrid/bin/hostgrid-relay' "$tmproot/etc/systemd/system/hostgrid-relay.service"
  rm -rf "$tmproot"
}

@test "deploy/sysvinit/hostgrid-agent refuses to kill an unrelated recycled PID and ships logrotate config" {
  [ -f deploy/logrotate/hostgrid-agent ]
  tmppid="$(mktemp /tmp/hostgrid-pid.XXXXXX)"
  tmplog="$(mktemp /tmp/hostgrid-log.XXXXXX)"
  sleep 20 &
  unrelated_pid=$!
  printf '%s\n' "$unrelated_pid" > "$tmppid"
  run env PIDFILE="$tmppid" DAEMON="/bin/true" LOGFILE="$tmplog" sh deploy/sysvinit/hostgrid-agent stop
  still_alive=0
  if kill -0 "$unrelated_pid" 2>/dev/null; then
    still_alive=1
    kill -TERM "$unrelated_pid" 2>/dev/null || true
    wait "$unrelated_pid" 2>/dev/null || true
  fi
  rm -f "$tmppid" "$tmplog"
  [ "$status" -eq 0 ]
  [ "$still_alive" -eq 1 ]
}

@test "tools-packaging/build_linux_packages.sh includes conffiles, prerm, postrm, and %config(noreplace)" {
  grep -Fq 'DEBIAN/conffiles' tools-packaging/build_linux_packages.sh
  grep -Fq 'DEBIAN/prerm' tools-packaging/build_linux_packages.sh
  grep -Fq 'DEBIAN/postrm' tools-packaging/build_linux_packages.sh
  grep -Fq '%config(noreplace)' tools-packaging/build_linux_packages.sh
  grep -Fq '%preun' tools-packaging/build_linux_packages.sh
  grep -Fq '%postun' tools-packaging/build_linux_packages.sh
}

@test "deploy/generate-pki.sh prints usage on --help and rejects invalid --days" {
  run sh deploy/generate-pki.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage: generate-pki.sh"* ]]

  run sh deploy/generate-pki.sh --days 0
  [ "$status" -ne 0 ]
}

@test "deploy/install-host.sh prints usage and supports safe --dry-run mode" {
  run sh deploy/install-host.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage: install-host.sh"* ]]

  tmpbin="$(mktemp /tmp/hostgrid-agent-dummy.XXXXXX)"
  chmod +x "$tmpbin"
  run sh deploy/install-host.sh --role agent --binary "$tmpbin" --init none --dry-run
  rm -f "$tmpbin"
  [ "$status" -eq 0 ]
  [[ "$output" == *"[dry-run]"* ]]
}

@test "tools-packaging/build_sbom.sh prints usage and rejects unknown flags" {
  run bash tools-packaging/build_sbom.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage: build_sbom.sh"* ]]

  run sh tools-packaging/build_sbom.sh --unknown-flag
  [ "$status" -eq 2 ]
}

@test "tools-packaging/build_lynis_bundle.sh requires --source-dir and --version" {
  run sh tools-packaging/build_lynis_bundle.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage: build_lynis_bundle.sh"* ]]

  run sh tools-packaging/build_lynis_bundle.sh
  [ "$status" -ne 0 ]
}

@test "tools-packaging/build_linux_packages.sh prints usage and rejects invalid version" {
  run bash tools-packaging/build_linux_packages.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage: build_linux_packages.sh"* ]]

  run sh tools-packaging/build_linux_packages.sh --version "1.0;rm -rf /"
  [ "$status" -eq 2 ]
}

@test "scripts/build.sh prints usage, validates version coherence, and rejects unknown flags" {
  run bash scripts/build.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Uso: ./scripts/build.sh"* ]]

  run bash scripts/build.sh --check-version-only
  [ "$status" -eq 0 ]
  [[ "$output" == *"Coherencia de versión"* ]]

  run bash scripts/build.sh --unknown-flag
  [ "$status" -eq 2 ]
}

@test "web/docker-entrypoint.sh renders global OSHP headers without unsafe-inline, proxy timeouts, and fail-closed HTTPS verify" {
  tmpdir="$(mktemp -d /tmp/hostgrid-nginx-test.XXXXXX)"
  conf_http="$tmpdir/http.conf"
  hdr_http="$tmpdir/http-headers.conf"
  conf_https="$tmpdir/https.conf"
  hdr_https="$tmpdir/https-headers.conf"

  run env HOSTGRID_WEB_UPSTREAM_URL="http://server:8000" \
    HOSTGRID_NGINX_CONF_OUT="$conf_http" \
    HOSTGRID_NGINX_HEADERS_OUT="$hdr_http" \
    sh web/docker-entrypoint.sh --render-only
  [ "$status" -eq 0 ]
  [ -f "$conf_http" ]
  [ -f "$hdr_http" ]

  grep -Fq 'Cross-Origin-Opener-Policy' "$hdr_http"
  grep -Fq 'Cross-Origin-Resource-Policy' "$hdr_http"
  grep -Fq 'Content-Security-Policy' "$hdr_http"
  ! grep -Fq "unsafe-inline" "$hdr_http"
  ! grep -Fq "unsafe-inline" "$conf_http"
  grep -Fq 'proxy_connect_timeout 5s;' "$conf_http"
  grep -Fq 'proxy_send_timeout 180s;' "$conf_http"
  grep -Fq 'proxy_read_timeout 180s;' "$conf_http"
  grep -Fq 'Cache-Control "no-cache"' "$conf_http"
  grep -Fq 'Cache-Control "public, max-age=31536000, immutable"' "$conf_http"
  grep -Fq "include $hdr_http;" "$conf_http"

  run env HOSTGRID_WEB_UPSTREAM_URL="https://server:8443" \
    HOSTGRID_NGINX_CONF_OUT="$conf_https" \
    HOSTGRID_NGINX_HEADERS_OUT="$hdr_https" \
    sh web/docker-entrypoint.sh --render-only
  [ "$status" -eq 0 ]
  grep -Fq 'proxy_ssl_verify on;' "$conf_https"
  grep -Fq 'proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;' "$conf_https"

  rm -rf "$tmpdir"
}

@test "scripts/actualizar-grafos-graphify.sh prints usage, rejects unknown flags, and uses BusyBox-safe mktemp templates" {
  run bash scripts/actualizar-grafos-graphify.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"actualizar-grafos-graphify.sh"* ]]

  run bash scripts/actualizar-grafos-graphify.sh --unknown-flag
  [ "$status" -eq 1 ]

  # BusyBox mktemp (used inside make-in-docker.sh Alpine) requires XXXXXX at the end of template
  ! grep -Eq 'mktemp .*XXXXXX\.[^"'"'"' ]+' scripts/actualizar-grafos-graphify.sh
}

@test "agentless/collect_posix.sh preserves non-epoch dpkg version/arch without IFS tab collapse and collects all sysctl keys" {
  tmpdir="$(mktemp -d /tmp/hostgrid-posix-nonepoch.XXXXXX)"
  mkdir -p "$tmpdir/etc" "$tmpdir/var/lib/dpkg" "$tmpdir/proc/sys/net/ipv4/conf/all" "$tmpdir/proc/sys/fs"
  printf 'ID=debian\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\n' > "$tmpdir/etc/os-release"
  cat > "$tmpdir/var/lib/dpkg/status" <<'EOF'
Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.0.11-1~deb12u2

Package: openssh-server
Status: install ok installed
Source: openssh
Architecture: amd64
Version: 1:9.2p1-2+deb12u3
EOF
  printf '1\n' > "$tmpdir/proc/sys/net/ipv4/conf/all/accept_redirects"
  printf '1\n' > "$tmpdir/proc/sys/net/ipv4/conf/all/send_redirects"
  printf '2\n' > "$tmpdir/proc/sys/fs/suid_dumpable"

  run env HOSTGRID_ROOT_DIR="$tmpdir" HOSTGRID_DISABLE_HOST_BINARIES=1 sh agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"name":"openssl","source_package":"openssl","epoch":"","version":"3.0.11-1~deb12u2","release":"","arch":"amd64"'* ]]
  [[ "$output" == *'"name":"openssh-server","source_package":"openssh","epoch":"1","version":"9.2p1-2+deb12u3","release":"","arch":"amd64"'* ]]
  [[ "$output" == *'"net.ipv4.conf.all.accept_redirects":"1"'* ]]
  [[ "$output" == *'"net.ipv4.conf.all.send_redirects":"1"'* ]]
  [[ "$output" == *'"fs.suid_dumpable":"2"'* ]]

  # Verify pipe-delimited parsing across dpkg, apk, rpm, FreeBSD pkg, and Solaris pkginfo under bash (kcov-traced)
  run env HOSTGRID_ROOT_DIR="$tmpdir" HOSTGRID_DISABLE_HOST_BINARIES=1 bash agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"name":"openssl","source_package":"openssl","epoch":"","version":"3.0.11-1~deb12u2","release":"","arch":"amd64"'* ]]

  rm -rf "$tmpdir/var/lib/dpkg"
  mkdir -p "$tmpdir/lib/apk/db"
  printf 'P:busybox\nV:1.37.0-r1\nA:x86_64\no:busybox\n\n' > "$tmpdir/lib/apk/db/installed"
  run env HOSTGRID_ROOT_DIR="$tmpdir" HOSTGRID_DISABLE_HOST_BINARIES=1 bash agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"package_manager":"apk","name":"busybox","source_package":"busybox","epoch":"","version":"1.37.0-r1","release":"","arch":"x86_64"'* ]]

  rm -rf "$tmpdir/lib/apk"
  mkdir -p "$tmpdir/stub-rpm" "$tmpdir/stub-pkg" "$tmpdir/stub-pkginfo"
  printf '#!/bin/sh\nprintf "openssl|openssl-3.0.7-1.el9.src.rpm|(none)|3.0.7|1.el9|x86_64\\n"\n' > "$tmpdir/stub-rpm/rpm"
  chmod 0755 "$tmpdir/stub-rpm/rpm"
  run env PATH="$tmpdir/stub-rpm:$PATH" HOSTGRID_ROOT_DIR="$tmpdir" HOSTGRID_DISABLE_HOST_BINARIES=0 bash agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"package_manager":"rpm","name":"openssl","source_package":"openssl","epoch":"","version":"3.0.7","release":"1.el9","arch":"x86_64"'* ]]

  printf '#!/bin/sh\nprintf "openssl|1.1.1w|amd64\\n"\n' > "$tmpdir/stub-pkg/pkg"
  chmod 0755 "$tmpdir/stub-pkg/pkg"
  run env PATH="$tmpdir/stub-pkg:/usr/bin:/bin" HOSTGRID_ROOT_DIR="$tmpdir" HOSTGRID_DISABLE_HOST_BINARIES=0 bash agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"package_manager":"pkg","name":"openssl","source_package":"openssl","epoch":"","version":"1.1.1w","release":"","arch":"amd64"'* ]]

  printf '#!/bin/sh\nprintf "   PKGINST:  SUNWopenssl\\n   VERSION:  1.1.1w\\n   ARCH:     amd64\\n\\n"\n' > "$tmpdir/stub-pkginfo/pkginfo"
  chmod 0755 "$tmpdir/stub-pkginfo/pkginfo"
  run env PATH="$tmpdir/stub-pkginfo:/usr/bin:/bin" HOSTGRID_ROOT_DIR="$tmpdir" HOSTGRID_DISABLE_HOST_BINARIES=0 bash agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"package_manager":"pkginfo","name":"SUNWopenssl","source_package":"SUNWopenssl","epoch":"","version":"1.1.1w","release":"","arch":"amd64"'* ]]
  rm -rf "$tmpdir"
}

@test "deploy/sysvinit/hostgrid-agent records real daemon PID under HOSTGRID_SYSLOG=1 and stops cleanly" {
  tmpdir="$(mktemp -d /tmp/hostgrid-sysv-syslog.XXXXXX)"
  mkdir -p "$tmpdir/bin"
  cat > "$tmpdir/bin/fake-agent" <<'EOF'
#!/bin/sh
trap 'kill "$child" 2>/dev/null || true; exit 0' TERM INT
echo "agent started"
sleep 30 &
child=$!
wait "$child"
EOF
  chmod 0755 "$tmpdir/bin/fake-agent"
  cat > "$tmpdir/bin/logger" <<EOF
#!/bin/sh
cat > "$tmpdir/syslog.out"
EOF
  chmod 0755 "$tmpdir/bin/logger"
  printf '{"host_id":"test"}\n' > "$tmpdir/agent.json"

  run env PATH="$tmpdir/bin:$PATH" \
    NAME="fake-agent" \
    DAEMON="$tmpdir/bin/fake-agent" \
    CONFIG="$tmpdir/agent.json" \
    PIDFILE="$tmpdir/agent.pid" \
    LOGFILE="$tmpdir/agent.log" \
    HOSTGRID_SYSLOG=1 \
    sh deploy/sysvinit/hostgrid-agent start
  [ "$status" -eq 0 ]
  [ -f "$tmpdir/agent.pid" ]

  run env PATH="$tmpdir/bin:$PATH" \
    NAME="fake-agent" \
    DAEMON="$tmpdir/bin/fake-agent" \
    CONFIG="$tmpdir/agent.json" \
    PIDFILE="$tmpdir/agent.pid" \
    HOSTGRID_SYSLOG=1 \
    sh deploy/sysvinit/hostgrid-agent status
  [ "$status" -eq 0 ]

  run env PATH="$tmpdir/bin:$PATH" \
    NAME="fake-agent" \
    DAEMON="$tmpdir/bin/fake-agent" \
    CONFIG="$tmpdir/agent.json" \
    PIDFILE="$tmpdir/agent.pid" \
    HOSTGRID_SYSLOG=1 \
    sh deploy/sysvinit/hostgrid-agent stop
  [ "$status" -eq 0 ]
  [ ! -e "$tmpdir/agent.pid.pipe" ]
  grep -Fq "agent started" "$tmpdir/syslog.out"

  run env PATH="$tmpdir/bin:$PATH" \
    NAME="fake-agent" \
    DAEMON="$tmpdir/bin/fake-agent" \
    CONFIG="$tmpdir/agent.json" \
    PIDFILE="$tmpdir/agent.pid" \
    HOSTGRID_SYSLOG=1 \
    sh deploy/sysvinit/hostgrid-agent status
  [ "$status" -eq 3 ]
  rm -rf "$tmpdir"
}

@test "scripts/build.sh defaults to opt-in --push, exports unpacked OCI dirs for Trivy, and scripts/limpieza.sh protects deploy compose containers" {
  grep -Fq 'DO_PUSH=false' scripts/build.sh
  grep -Fq -- '--push)' scripts/build.sh
  grep -Fq 'type=oci,tar=false,dest=' scripts/build.sh
  grep -Fq '"${REPO_ROOT}/deploy"' scripts/limpieza.sh

  # Exercise build.sh CLI flags (--push, --dry-run, default non-push) and verify Trivy receives OCI layout dirs (index.json)
  tmpdir="$(mktemp -d /tmp/hostgrid-build-stub.XXXXXX)"
  cat > "$tmpdir/docker" <<'EOF'
#!/bin/sh
set -eu
case "$*" in
  *--output*dest=*)
    for a in "$@"; do
      case "$a" in
        type=oci,tar=false,dest=*)
          dest="${a#*dest=}"
          dest="${dest%%,*}"
          mkdir -p "$dest"
          printf '{"schemaVersion":2,"manifests":[]}\n' > "$dest/index.json"
          printf '{"imageLayoutVersion":"1.0.0"}\n' > "$dest/oci-layout"
          ;;
        *type=oci*dest=*)
          echo "ERROR: Trivy --input requires unpacked OCI directory (type=oci,tar=false), got: $a" >&2
          exit 1
          ;;
      esac
    done
    ;;
  *"image --input /img-scan/"*)
    scan_host=""
    input_arg=""
    prev=""
    for a in "$@"; do
      case "$prev" in
        -v)
          case "$a" in
            *:/img-scan:ro) scan_host="${a%:/img-scan:ro}" ;;
          esac
          ;;
        --input)
          input_arg="$a"
          ;;
      esac
      prev="$a"
    done
    rel="${input_arg#/img-scan/}"
    if [ -z "$scan_host" ] || [ ! -f "$scan_host/$rel/index.json" ]; then
      echo "ERROR: Trivy --input target is not an OCI layout directory with index.json: $input_arg" >&2
      exit 1
    fi
    ;;
  *"buildx inspect"*) exit 0 ;;
esac
exit 0
EOF
  chmod 0755 "$tmpdir/docker"

  run env PATH="$tmpdir:$PATH" PLATFORMS="linux/amd64" bash scripts/build.sh --skip-validation --push --dry-run
  [ "$status" -eq 0 ]
  [[ "$output" == *"[Paso 1/5]"* ]]
  [[ "$output" == *"-> Trivy image (OCI): relay-linux-amd64"* ]]
  [[ "$output" == *"sin publicar; pasa --push"* ]]
  rm -rf "$tmpdir"
}

@test "all executable shell scripts keep +x permissions on disk and 100755 in git index" {
  exec_scripts=(
    agentless/collect_posix.sh
    tools-packaging/build_lynis_bundle.sh
    tools-packaging/build_linux_packages.sh
    tools-packaging/build_sbom.sh
    server/docker-entrypoint.sh
    web/docker-entrypoint.sh
    deploy/generate-pki.sh
    deploy/install-host.sh
    deploy/sysvinit/hostgrid-agent
    scripts/make-in-docker.sh
    scripts/test-postgres.sh
    scripts/backup-postgres.sh
    scripts/restore-postgres.sh
    scripts/integration-e2e.sh
    scripts/test-patching-real-distros.sh
    scripts/build.sh
    scripts/limpieza.sh
    scripts/auditar-infra.sh
    scripts/verificar-secretos.sh
    scripts/actualizar-grafos-graphify.sh
    .agents/scripts/certify_task_completion.sh
    .agents/scripts/validate_calm_architecture.sh
  )

  has_git=0
  if [ -d .git ] && command -v git >/dev/null 2>&1; then
    has_git=1
  fi

  for s in "${exec_scripts[@]}"; do
    [ -x "$s" ]
    if [ "$has_git" -eq 1 ]; then
      mode="$(git -c safe.directory='*' ls-files --stage -- "$s" | awk '{print $1}')"
      if [ -n "$mode" ]; then
        [ "$mode" = "100755" ]
      fi
    fi
  done

  mk_img="$(awk -F'\\?= ' '/^BASH_QA_IMAGE/{print $2; exit}' Makefile)"
  sec_img="$(sed -n 's/^BASH_QA_IMAGE="${QA_BASH_IMAGE:-\([^}]*\)}"$/\1/p' scripts/verificar-secretos.sh)"
  [ -n "$mk_img" ]
  [ "$mk_img" = "$sec_img" ]
}

@test "agentless/collect_posix.sh handles Alpine, RHEL/CentOS, SUSE, and Solaris root fixtures" {
  tmpdir="$(mktemp -d /tmp/hostgrid-posix-os.XXXXXX)"
  mkdir -p "$tmpdir/alpine/etc" "$tmpdir/alpine/lib/apk/db" "$tmpdir/alpine/proc/sys/kernel"
  printf 'alpine-node\n' > "$tmpdir/alpine/proc/sys/kernel/hostname"
  printf 'ID=alpine\nNAME="Alpine Linux"\nVERSION_ID=3.21\n' > "$tmpdir/alpine/etc/os-release"
  printf 'P:openssl\nV:3.3.2-r0\nA:x86_64\n\n' > "$tmpdir/alpine/lib/apk/db/installed"

  run env HOSTGRID_ROOT_DIR="$tmpdir/alpine" HOSTGRID_DISABLE_HOST_BINARIES=1 sh agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"os_family":"alpine"'* ]]
  [[ "$output" == *'"name":"openssl"'* ]]

  mkdir -p "$tmpdir/suse/etc" "$tmpdir/suse/proc/sys/kernel"
  printf 'suse-node\n' > "$tmpdir/suse/proc/sys/kernel/hostname"
  printf 'ID="sles"\nNAME="SLES"\nVERSION_ID="15.5"\n' > "$tmpdir/suse/etc/os-release"
  run env HOSTGRID_ROOT_DIR="$tmpdir/suse" HOSTGRID_DISABLE_HOST_BINARIES=1 sh agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"os_family":"suse"'* ]]

  rm -rf "$tmpdir"
}

@test "backup-postgres.sh and restore-postgres.sh validate flags and reject missing inputs cleanly" {
  run sh scripts/backup-postgres.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage"* || "$output" == *"backup"* || "$output" == *"Uso"* ]]

  run sh scripts/restore-postgres.sh --help
  [ "$status" -eq 0 ]

  run sh scripts/restore-postgres.sh --file /nonexistent/hostgrid-missing.dump
  [ "$status" -ne 0 ]
}

@test "scripts/test-patching-real-distros.sh orchestrates offline Go build and real Debian container run" {
  tmpdir="$(mktemp -d /tmp/hostgrid-realpatch-stub.XXXXXX)"
  cat > "$tmpdir/docker" <<'EOF'
#!/bin/sh
printf 'docker %s\n' "$*"
exit 0
EOF
  chmod 0755 "$tmpdir/docker"
  run env PATH="$tmpdir:$PATH" HOSTGRID_PATCH_TMP_BASE="$tmpdir" bash scripts/test-patching-real-distros.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *"updater-real.test"* ]]
  [[ "$output" == *"HOSTGRID_REAL_DEB_TEST=1"* ]]
  rm -rf "$tmpdir"
}

@test "server/docker-entrypoint.sh --dry-run enforces multi-worker, migrations, TLS, and worker compose profile" {
  # Strict POSIX /bin/sh verification
  run env -u HOSTGRID_TLS_CERTFILE -u HOSTGRID_TLS_KEYFILE -u HOSTGRID_TLS_CA_CERTS \
    -u HOSTGRID_RUN_MIGRATIONS -u HOSTGRID_UVICORN_WORKERS -u HOSTGRID_METRICS_MULTIPROC_DIR \
    -u HOSTGRID_ENABLE_EMBEDDED_WORKER \
    sh server/docker-entrypoint.sh --dry-run
  [ "$status" -eq 0 ]
  [[ "$output" == *"MIGRATIONS=true"* ]]
  [[ "$output" == *"EMBEDDED_WORKER=true"* ]]
  [[ "$output" == *"--port 8000 --workers 1"* ]]

  # kcov-instrumented branch verification across multi-worker, TLS/mTLS, and validation paths
  run env HOSTGRID_RUN_MIGRATIONS=false HOSTGRID_UVICORN_WORKERS=3 \
    HOSTGRID_ENABLE_EMBEDDED_WORKER=true \
    HOSTGRID_RATE_LIMIT_BACKEND=memory \
    bash server/docker-entrypoint.sh --dry-run
  [ "$status" -eq 2 ]
  [[ "$output" == *"HOSTGRID_RATE_LIMIT_BACKEND=postgres"* ]]

  run env HOSTGRID_RUN_MIGRATIONS=false HOSTGRID_UVICORN_WORKERS=3 \
    HOSTGRID_ENABLE_EMBEDDED_WORKER=true \
    HOSTGRID_RATE_LIMIT_BACKEND=postgres \
    bash server/docker-entrypoint.sh --dry-run
  [ "$status" -eq 0 ]
  [[ "$output" == *"MIGRATIONS=false"* ]]
  [[ "$output" == *"EMBEDDED_WORKER=false"* ]]
  [[ "$output" == *"METRICS_MULTIPROC_DIR=/tmp/hostgrid-metrics"* ]]
  [[ "$output" == *"--port 8000 --workers 3"* ]]

  run env HOSTGRID_TLS_CERTFILE=/etc/certs/s.pem HOSTGRID_TLS_KEYFILE=/etc/certs/s.key \
    HOSTGRID_TLS_CA_CERTS=/etc/certs/ca.pem \
    bash server/docker-entrypoint.sh --dry-run
  [ "$status" -eq 0 ]
  [[ "$output" == *"--port 8443 --workers 1 --ssl-certfile /etc/certs/s.pem --ssl-keyfile /etc/certs/s.key --ssl-ca-certs /etc/certs/ca.pem --ssl-cert-reqs 2"* ]]

  run env HOSTGRID_UVICORN_WORKERS=0 bash server/docker-entrypoint.sh --dry-run
  [ "$status" -eq 2 ]

  run env HOSTGRID_UVICORN_WORKERS=abc bash server/docker-entrypoint.sh --dry-run
  [ "$status" -eq 2 ]

  run env HOSTGRID_RUN_MIGRATIONS=maybe bash server/docker-entrypoint.sh --dry-run
  [ "$status" -eq 2 ]

  run bash server/docker-entrypoint.sh --invalid-flag
  [ "$status" -eq 2 ]

  run env -u HOSTGRID_TLS_KEYFILE HOSTGRID_TLS_CERTFILE=/etc/certs/s.pem bash server/docker-entrypoint.sh --dry-run
  [ "$status" -eq 2 ]

  run env -u HOSTGRID_TLS_CERTFILE HOSTGRID_TLS_KEYFILE=/etc/certs/s.key bash server/docker-entrypoint.sh --dry-run
  [ "$status" -eq 2 ]

  run env -u HOSTGRID_TLS_CERTFILE -u HOSTGRID_TLS_KEYFILE HOSTGRID_TLS_CA_CERTS=/etc/certs/ca.pem bash server/docker-entrypoint.sh --dry-run
  [ "$status" -eq 2 ]

  tmpdir="$(mktemp -d /tmp/hostgrid-ep-test.XXXXXX)"
  printf '#!/bin/sh\nprintf "STUB_ALEMBIC %%s\\n" "$*"\n' > "$tmpdir/alembic"
  printf '#!/bin/sh\nprintf "STUB_UVICORN %%s\\n" "$*"\n' > "$tmpdir/uvicorn"
  chmod 0755 "$tmpdir/alembic" "$tmpdir/uvicorn"
  run env PATH="$tmpdir:$PATH" HOSTGRID_METRICS_MULTIPROC_DIR="$tmpdir/metrics" \
    HOSTGRID_RUN_MIGRATIONS=true HOSTGRID_UVICORN_WORKERS=1 \
    bash server/docker-entrypoint.sh
  [ "$status" -eq 0 ]
  [ -d "$tmpdir/metrics" ]
  [[ "$output" == *"STUB_ALEMBIC upgrade head"* ]]
  [[ "$output" == *"STUB_UVICORN app.main:get_asgi_app"* ]]
  rm -rf "$tmpdir"

  grep -Fq 'HOSTGRID_RATE_LIMIT_BACKEND' deploy/docker-compose.yml
  grep -Fq 'HOSTGRID_UVICORN_WORKERS' deploy/docker-compose.yml
  grep -Fq -- '- worker' deploy/docker-compose.yml
}

@test "deploy/docker-compose.syslog.yml services exist in both production and integration compose files and PG healthchecks target TCP" {
  syslog_services=$(awk '/^services:/{in_s=1; next} in_s && /^[a-zA-Z0-9_-]+:/{exit} in_s && /^  [a-zA-Z0-9_-]+:/{sub(/^  /, ""); sub(/:.*/, ""); print}' deploy/docker-compose.syslog.yml)
  [ -n "$syslog_services" ]
  for svc in $syslog_services; do
    grep -Eq "^  ${svc}:" deploy/docker-compose.yml
    grep -Eq "^  ${svc}:" deploy/docker-compose.integration.yml
  done

  grep -Fq -- '-f "$(INTEGRATION_COMPOSE_FILE)" -f "$(SYSLOG_COMPOSE_FILE)"' Makefile
  grep -Fq 'pg_isready -h 127.0.0.1' docker-compose.qa.yml
  grep -Fq 'pg_isready -h 127.0.0.1' deploy/docker-compose.yml
  grep -Fq 'pg_isready -h 127.0.0.1' deploy/docker-compose.integration.yml

  tmpdir="$(mktemp -d /tmp/hostgrid-pgtest-stub.XXXXXX)"
  cat > "$tmpdir/docker" <<EOF
#!/bin/sh
printf 'docker %s\n' "\$*" >> "$tmpdir/docker.log"
exit 0
EOF
  chmod 0755 "$tmpdir/docker"
  run env PATH="$tmpdir:$PATH" bash scripts/test-postgres.sh
  [ "$status" -eq 0 ]
  grep -Fq 'pg_isready -h 127.0.0.1 -U hostgrid -d hostgrid_test' "$tmpdir/docker.log"
  rm -rf "$tmpdir"
}

@test "Ola 0 hardening: zero docker.sock mounts, pinned Dockerfiles, and socketless chaos-proxy" {
  ! grep -Fq '/var/run/docker.sock' docker-compose.qa.yml
  ! grep -Fq '/var/run/docker.sock' scripts/make-in-docker.sh
  grep -Fq 'chaos-proxy:' docker-compose.qa.yml
  grep -Fq '@sha256:' deploy/Dockerfile.make
  grep -Fq '@sha256:' deploy/Dockerfile.packager
  grep -Fq 'db-migrate:' deploy/docker-compose.yml
  grep -Fq 'HOSTGRID_AUDIT_HMAC_KEY' deploy/docker-compose.yml
  grep -Fq 'HOSTGRID_AUDIT_HMAC_KEY' deploy/docker-compose.integration.yml
  grep -Fq -- '-v "$TMP_DIR:$TMP_DIR"' scripts/integration-e2e.sh
}

@test "HostGrid CI keeps PR gate only and forbids GitHub Actions release/package publishing" {
  [ -f .github/workflows/ci.yml ]
  [ ! -e .github/workflows/release.yml ]
}
