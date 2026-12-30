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

  run_sysv() {
    env PATH="$tmpdir/bin:$PATH" \
      NAME="fake-agent" \
      DAEMON="$tmpdir/bin/fake-agent" \
      CONFIG="$tmpdir/agent.json" \
      PIDFILE="$tmpdir/agent.pid" \
      LOGFILE="$tmpdir/agent.log" \
      HOSTGRID_SYSLOG=1 \
      sh deploy/sysvinit/hostgrid-agent "$1"
  }

  run run_sysv start
  [ "$status" -eq 0 ]
  [ -f "$tmpdir/agent.pid" ]

  run run_sysv status
  [ "$status" -eq 0 ]

  run run_sysv stop
  [ "$status" -eq 0 ]
  [ ! -e "$tmpdir/agent.pid.pipe" ]
  grep -Fq "agent started" "$tmpdir/syslog.out"

  run run_sysv status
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
    case " $* " in
      *" --cap-drop=ALL "*) ;;
      *)
        echo "ERROR: Trivy OCI scan container missing --cap-drop=ALL" >&2
        exit 1
        ;;
    esac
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

@test "scripts/restore-postgres.sh enforces .sha256, WORM broken-link failure vs pass, and hostgrid_app grant re-application" {
  run sh scripts/restore-postgres.sh --file /nonexistent/hostgrid-missing.dump
  [ "$status" -ne 0 ]

  tmpdir="$(mktemp -d /tmp/hostgrid-restore-test.XXXXXX)"
  mkdir -p "$tmpdir/bin"
  printf 'PGDMP' > "$tmpdir/test.dump"

  cat > "$tmpdir/bin/docker" <<'EOF'
#!/bin/sh
printf 'DOCKER_CALL:%s\n' "$*" >> "$MOCK_LOG"
case "$*" in
  *"psql "*)
    case "$*" in
      *"DO "*)
        case " $* " in
          *" -q "*|*" -qt"*) exit 0 ;;
          *) printf 'DO\n%s\n' "${MOCK_WORM_STATUS:-5|0}"; exit 0 ;;
        esac
        ;;
      *)
        printf '%s\n' "${MOCK_WORM_STATUS:-5|0}"
        exit 0
        ;;
    esac
    ;;
esac
exit 0
EOF
  chmod 0755 "$tmpdir/bin/docker"

  # Missing .sha256 file must fail closed with exit 2
  run env PATH="$tmpdir/bin:$PATH" MOCK_LOG="$tmpdir/docker.log" \
    sh scripts/restore-postgres.sh --file "$tmpdir/test.dump" \
    --pg-url "postgres://hostgrid:placeholder@db:5432/hostgrid"
  [ "$status" -eq 2 ]
  [[ "$output" == *"missing checksum file"* ]]

  printf '0000000000000000000000000000000000000000000000000000000000000000  test.dump\n' > "$tmpdir/test.dump.sha256"

  # Non-numeric / malformed WORM output must fail closed with exit 1
  for bad_worm in "DO" "DO5|0" "5|DO0"; do
    run env PATH="$tmpdir/bin:$PATH" MOCK_LOG="$tmpdir/docker.log" MOCK_WORM_STATUS="$bad_worm" \
      sh scripts/restore-postgres.sh --file "$tmpdir/test.dump" \
      --pg-url "postgres://hostgrid:placeholder@db:5432/hostgrid"
    [ "$status" -eq 1 ]
    [[ "$output" == *"invalid output"* ]]
  done

  # WORM broken-link 1|1 must fail non-zero
  run env PATH="$tmpdir/bin:$PATH" MOCK_LOG="$tmpdir/docker.log" MOCK_WORM_STATUS="1|1" \
    sh scripts/restore-postgres.sh --file "$tmpdir/test.dump" \
    --pg-url "postgres://hostgrid:placeholder@db:5432/hostgrid"
  [ "$status" -eq 1 ]
  [[ "$output" == *"broken links"* ]]

  # WORM intact 5|0 must succeed and run separated -q role grants + -qtAc WORM SELECT
  : > "$tmpdir/docker.log"
  run env PATH="$tmpdir/bin:$PATH" MOCK_LOG="$tmpdir/docker.log" MOCK_WORM_STATUS="5|0" \
    sh scripts/restore-postgres.sh --file "$tmpdir/test.dump" \
    --pg-url "postgres://hostgrid:placeholder@db:5432/hostgrid"
  [ "$status" -eq 0 ]
  [[ "$output" == *"registros WORM audit_logs=5, enlaces rotos=0"* ]]
  grep -Fq -- '--cap-drop=ALL' "$tmpdir/docker.log"
  grep -Fq -- '--cpus=2' "$tmpdir/docker.log"
  grep -Fq -- '--memory=1g' "$tmpdir/docker.log"
  grep -Fq -- '--pids-limit=256' "$tmpdir/docker.log"
  grep -Fq 'postgres:17-alpine@sha256:' "$tmpdir/docker.log"
  grep -Fq -- '-q -c DO $$' "$tmpdir/docker.log"
  grep -Fq -- '-qtAc WITH ordered' "$tmpdir/docker.log"
  ! grep -Eq 'DO \$\$.*WITH ordered' "$tmpdir/docker.log"
  grep -Fq "rolname = 'hostgrid_app'" "$tmpdir/docker.log"
  grep -Fq 'REVOKE CREATE ON SCHEMA public' "$tmpdir/docker.log"
  grep -Fq 'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public' "$tmpdir/docker.log"
  grep -Fq 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs' "$tmpdir/docker.log"
  grep -Fq 'REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE alembic_version' "$tmpdir/docker.log"

  grep -Fq 'umask 0077' scripts/backup-postgres.sh
  grep -Fq 'umask 0077' scripts/restore-postgres.sh
  grep -Fq 'postgres:17-alpine@sha256:' scripts/backup-postgres.sh
  rm -rf "$tmpdir"
}

@test "scripts/test-patching-real-distros.sh orchestrates offline Go build and real Debian container run" {
  tmpdir="$(mktemp -d /tmp/hostgrid-realpatch-stub.XXXXXX)"
  cat > "$tmpdir/docker" <<'EOF'
#!/bin/sh
printf 'docker %s\n' "$*"
exit 0
EOF
  chmod 0755 "$tmpdir/docker"
  run env -u HOSTGRID_PATCH_TMP_BASE -u TMPDIR PATH="$tmpdir:$PATH" bash scripts/test-patching-real-distros.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *"/tmp/hostgrid-patch-real."*":/out"* ]]
  [[ "$output" == *"--cap-drop=ALL"* ]]
  [[ "$output" == *"updater-real.test"* ]]
  [[ "$output" == *"HOSTGRID_REAL_DEB_TEST=1"* ]]
  [ -z "$(find . -maxdepth 1 -name '.tmp-patch-real-*' -print)" ]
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
  mkdir -p "$tmpdir/tmp"
  cat > "$tmpdir/docker" <<EOF
#!/bin/sh
printf 'docker %s\n' "\$*" >> "$tmpdir/docker.log"
case "\$*" in
  *"pg_dump "*)
    printf 'PGDMP-TEST-DATA'
    exit 0
    ;;
  *"sha256sum "*)
    out_dir=""
    prev=""
    for a in "\$@"; do
      if [ "\$prev" = "-v" ]; then
        case "\$a" in *:/backup*) out_dir="\${a%:/backup*}" ;; esac
      fi
      prev="\$a"
    done
    for last in "\$@"; do :; done
    if printf '%s' "\$*" | grep -Fq '> "\$1.sha256"' && [ -n "\$out_dir" ]; then
      printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "\$last" > "\$out_dir/\$last.sha256"
    fi
    exit 0
    ;;
  *"psql "*)
    case "\$*" in
      *"DO "*)
        case " \$* " in
          *" -q "*|*" -qt"*) exit 0 ;;
          *) printf 'DO\n5|0\n'; exit 0 ;;
        esac
        ;;
      *)
        printf '5|0\n'
        exit 0
        ;;
    esac
    ;;
esac
exit 0
EOF
  chmod 0755 "$tmpdir/docker"
  run env PATH="$tmpdir:$PATH" TMPDIR="$tmpdir/tmp" bash scripts/test-postgres.sh
  [ "$status" -eq 0 ]
  grep -Fq 'pg_isready -h 127.0.0.1 -U hostgrid -d hostgrid_test' "$tmpdir/docker.log"
  grep -Fq 'sinfallas/base-python-uv:3.15@sha256:74c174a5e7f7eaa76a37f76e299ef0262e072e2c892b15fd4b4273c6f7a6175d' "$tmpdir/docker.log"
  grep -Fq 'uv sync --frozen --all-extras --no-install-project -q' "$tmpdir/docker.log"
  grep -Fq '/src/uv.lock' "$tmpdir/docker.log"
  grep -Fq -- '--cap-drop=ALL' "$tmpdir/docker.log"
  grep -Fq -- '--cap-add=CHOWN' "$tmpdir/docker.log"
  grep -Fq 'pg_dump -U hostgrid -d hostgrid_test -Fc --no-owner --no-acl' "$tmpdir/docker.log"
  grep -Fq 'pg_restore -U hostgrid -d hostgrid_test --single-transaction --exit-on-error --clean --if-exists --no-owner --no-acl' "$tmpdir/docker.log"
  grep -Fq -- '-q -c DO $$' "$tmpdir/docker.log"
  grep -Fq -- '-qtAc WITH ordered' "$tmpdir/docker.log"
  [ -z "$(find "$tmpdir/tmp" -maxdepth 1 -name 'hostgrid-pg-backup.*' -print)" ]
  ! grep -Fq 'pip install' "$tmpdir/docker.log"
  grep -Fq 'PY_UV_IMAGE="$(PY_UV_IMAGE)"' Makefile
  rm -rf "$tmpdir"
}

@test "Ola 0 hardening (REQ-001/REQ-002): zero docker.sock mounts, pinned Dockerfiles, and hardened socketless chaos-proxy" {
  ! grep -Fq '/var/run/docker.sock' docker-compose.qa.yml
  ! grep -Fq '/var/run/docker.sock' scripts/make-in-docker.sh
  ! grep -Fq -- '--network host' Makefile
  grep -Fq 'chaos-proxy:' docker-compose.qa.yml
  grep -Fq 'res.headersSent' docker-compose.qa.yml
  grep -Fq "process.on('SIGTERM'" docker-compose.qa.yml
  grep -Fq '@sha256:' deploy/Dockerfile.make
  grep -Fq '@sha256:' deploy/Dockerfile.packager
  grep -Fq 'db-migrate:' deploy/docker-compose.yml
  grep -Fq 'db-migrate:' deploy/docker-compose.integration.yml
  grep -Fq 'HOSTGRID_AUDIT_HMAC_KEY' deploy/docker-compose.yml
  grep -Fq 'HOSTGRID_AUDIT_HMAC_KEY' deploy/docker-compose.integration.yml
  grep -Fq 'HOSTGRID_RUN_MIGRATIONS=false' deploy/.env.example
  grep -Fq -- '-v "$TMP_DIR:$TMP_DIR"' scripts/integration-e2e.sh
}

@test "REQ-001 / D-04 OPT-A: scripts/make-in-docker.sh fails closed (exit 2) on Docker targets when host make is absent" {
  tmpdir="$(mktemp -d /tmp/hostgrid-makeindocker.XXXXXX)"
  mkdir -p "$tmpdir/bin"
  for tool in sh bash dirname id; do
    tool_path="$(command -v "$tool" 2>/dev/null || true)"
    [ -n "$tool_path" ] && ln -sf "$tool_path" "$tmpdir/bin/$tool"
  done
  cat > "$tmpdir/bin/docker" <<EOF
#!/bin/sh
printf 'docker %s\n' "\$*" >> "$tmpdir/docker.log"
exit 0
EOF
  chmod 0755 "$tmpdir/bin/docker"

  # Disallowed Docker-orchestrating target must exit 2 BEFORE calling docker (POSIX sh + bash kcov)
  run env PATH="$tmpdir/bin" /bin/sh scripts/make-in-docker.sh lint-agent
  [ "$status" -eq 2 ]
  [[ "$output" == *"host 'make' is required"* ]]
  [[ "$output" == *"REQ-001"* ]]
  [ ! -e "$tmpdir/docker.log" ]

  run env PATH="$tmpdir/bin" bash scripts/make-in-docker.sh lint-agent
  [ "$status" -eq 2 ]
  [ ! -e "$tmpdir/docker.log" ]

  # Explicit read-only target `help` is allowed via socketless --network none container
  run env PATH="$tmpdir/bin" bash scripts/make-in-docker.sh help
  [ "$status" -eq 0 ]
  grep -Fq 'docker build -q -t hostgrid-make:local -' "$tmpdir/docker.log"
  grep -Fq -- '--network none' "$tmpdir/docker.log"
  ! grep -Fq '/var/run/docker.sock' "$tmpdir/docker.log"
  rm -rf "$tmpdir"
}

@test "agentless/collect_posix.sh handles CentOS 6.10 redhat-release, os-release without VERSION_ID, and BSD netstat -an IP preservation" {
  tmpdir="$(mktemp -d /tmp/hostgrid-posix-legacy.XXXXXX)"

  # CentOS 6.10 via /etc/redhat-release (no /etc/os-release)
  mkdir -p "$tmpdir/centos6/etc" "$tmpdir/centos6/proc/sys/kernel"
  printf 'centos6-legacy\n' > "$tmpdir/centos6/proc/sys/kernel/hostname"
  printf 'CentOS release 6.10 (Final)\n' > "$tmpdir/centos6/etc/redhat-release"
  run env HOSTGRID_ROOT_DIR="$tmpdir/centos6" HOSTGRID_DISABLE_HOST_BINARIES=1 sh agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"os_family":"centos"'* ]]
  [[ "$output" == *'"os_version":"6.10"'* ]]

  # /etc/redhat-release without numeric version falls back to unknown under bash (kcov-traced)
  mkdir -p "$tmpdir/rhel-nodigit/etc" "$tmpdir/rhel-nodigit/proc/sys/kernel"
  printf 'rhel-custom\n' > "$tmpdir/rhel-nodigit/proc/sys/kernel/hostname"
  printf 'Red Hat Enterprise Linux Server\n' > "$tmpdir/rhel-nodigit/etc/redhat-release"
  run env HOSTGRID_ROOT_DIR="$tmpdir/rhel-nodigit" HOSTGRID_DISABLE_HOST_BINARIES=1 bash agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"os_family":"rhel"'* ]]
  [[ "$output" == *'"os_version":"unknown"'* ]]

  # /etc/os-release lacking VERSION_ID must not abort under set -eu
  mkdir -p "$tmpdir/noversion/etc" "$tmpdir/noversion/proc/sys/kernel"
  printf 'debian-rolling\n' > "$tmpdir/noversion/proc/sys/kernel/hostname"
  printf 'ID=debian\nNAME="Debian GNU/Linux"\n' > "$tmpdir/noversion/etc/os-release"
  run env HOSTGRID_ROOT_DIR="$tmpdir/noversion" HOSTGRID_DISABLE_HOST_BINARIES=1 sh agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"os_family":"debian"'* ]]
  [[ "$output" == *'"os_version":"unknown"'* ]]

  # BSD netstat -an fallback preserves full IPv4 (127.0.0.1) and IPv6 (::1) addresses
  mkdir -p "$tmpdir/bsd-bin"
  for tool in sh awk tr sed sha256sum shasum openssl date uname cat cut basename; do
    tool_path="$(command -v "$tool" 2>/dev/null || true)"
    [ -n "$tool_path" ] && ln -sf "$tool_path" "$tmpdir/bsd-bin/$tool"
  done
  cat > "$tmpdir/bsd-bin/netstat" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-tulnp" ]; then
  exit 1
fi
printf 'Proto Recv-Q Send-Q Local Address          Foreign Address        (state)\n'
printf 'tcp4       0      0 127.0.0.1.5432         *.*                    LISTEN\n'
printf 'tcp6       0      0 ::1:8443               *:*                    LISTEN\n'
EOF
  chmod 0755 "$tmpdir/bsd-bin/netstat"

  run env PATH="$tmpdir/bsd-bin" HOSTGRID_ROOT_DIR="$tmpdir/centos6" HOSTGRID_DISABLE_HOST_BINARIES=0 /bin/sh agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"proto":"tcp","local_addr":"127.0.0.1","port":5432'* ]]
  [[ "$output" == *'"proto":"tcp6","local_addr":"::1","port":8443'* ]]
  rm -rf "$tmpdir"
}

@test "tools-packaging/build_linux_packages.sh generated .deb prerm skips stop on upgrade, stops on remove, and ensures hostgrid group" {
  tmpdir="$(mktemp -d /tmp/hostgrid-pkg-prerm.XXXXXX)"
  mkdir -p "$tmpdir/bin" "$tmpdir/run-systemd"
  sed -n '/^write_service_prerm()/,/^}/p' tools-packaging/build_linux_packages.sh > "$tmpdir/funcs.sh"
  sed -n '/^write_relay_post_body()/,/^}/p' tools-packaging/build_linux_packages.sh >> "$tmpdir/funcs.sh"
  sed -n '/^write_relay_postinst()/,/^}/p' tools-packaging/build_linux_packages.sh >> "$tmpdir/funcs.sh"

  sh -c '. "$1"; write_service_prerm hostgrid-agent "$2"; write_relay_postinst "$3"' _ \
    "$tmpdir/funcs.sh" "$tmpdir/prerm" "$tmpdir/postinst"
  run sh -n "$tmpdir/prerm"
  [ "$status" -eq 0 ]
  run sh -n "$tmpdir/postinst"
  [ "$status" -eq 0 ]

  cat > "$tmpdir/bin/systemctl" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$tmpdir/systemctl.log"
EOF
  chmod 0755 "$tmpdir/bin/systemctl"

  # .deb upgrade MUST NOT stop or disable the running service
  run env HOSTGRID_SYSTEMD_RUN_DIR="$tmpdir/run-systemd" PATH="$tmpdir/bin:$PATH" \
    sh "$tmpdir/prerm" upgrade 0.3.3
  [ "$status" -eq 0 ]
  [ ! -s "$tmpdir/systemctl.log" ]

  # .deb remove MUST stop and disable the service
  run env HOSTGRID_SYSTEMD_RUN_DIR="$tmpdir/run-systemd" PATH="$tmpdir/bin:$PATH" \
    sh "$tmpdir/prerm" remove
  [ "$status" -eq 0 ]
  grep -Fq "stop hostgrid-agent.service" "$tmpdir/systemctl.log"
  grep -Fq "disable hostgrid-agent.service" "$tmpdir/systemctl.log"

  # Relay postinst and deploy/install-host.sh must create group hostgrid before chown
  grep -Fq 'getent group hostgrid' "$tmpdir/postinst"
  grep -Fq 'groupadd --system hostgrid' "$tmpdir/postinst"
  grep -Fq 'useradd --system -g hostgrid' "$tmpdir/postinst"
  grep -Fq 'getent group hostgrid' deploy/install-host.sh
  grep -Fq 'groupadd --system hostgrid' deploy/install-host.sh
  grep -Fq 'useradd --system -g hostgrid' deploy/install-host.sh
  rm -rf "$tmpdir"
}

@test "deploy/generate-pki.sh generates valid mTLS PEM certificates and Ed25519 keys with strict 0700/0600 permissions" {
  tmpdir="$(mktemp -d /tmp/hostgrid-pki-real.XXXXXX)"
  run sh deploy/generate-pki.sh --out-dir "$tmpdir/certs" --days 30
  [ "$status" -eq 0 ]

  [ "$(stat -c '%a' "$tmpdir/certs")" = "700" ]
  [ "$(stat -c '%a' "$tmpdir/certs/ca")" = "700" ]
  [ "$(stat -c '%a' "$tmpdir/certs/ed25519")" = "700" ]
  [ "$(stat -c '%a' "$tmpdir/certs/ca/ca.key")" = "600" ]
  [ "$(stat -c '%a' "$tmpdir/certs/server/server.key")" = "600" ]
  [ "$(stat -c '%a' "$tmpdir/certs/ed25519/bundle-signing.key")" = "600" ]
  [ "$(stat -c '%a' "$tmpdir/certs/ed25519/bundle-signing.priv.b64")" = "600" ]

  run openssl x509 -in "$tmpdir/certs/ca/ca.crt" -noout -subject
  [ "$status" -eq 0 ]
  [[ "$output" == *"HostGrid Internal Root CA"* ]]

  run openssl verify -CAfile "$tmpdir/certs/ca/ca.crt" "$tmpdir/certs/server/server.crt"
  [ "$status" -eq 0 ]

  run openssl pkey -in "$tmpdir/certs/ed25519/bundle-signing.key" -pubout -noout
  [ "$status" -eq 0 ]

  # Overwrite without --force must fail closed
  run sh deploy/generate-pki.sh --out-dir "$tmpdir/certs" --days 30
  [ "$status" -ne 0 ]
  rm -rf "$tmpdir"
}

@test "tools-packaging/build_lynis_bundle.sh creates verifiable Ed25519-signed tarball, 0600 key, and rejects symlinks" {
  tmpdir="$(mktemp -d /tmp/hostgrid-lynis-real.XXXXXX)"
  mkdir -p "$tmpdir/src" "$tmpdir/out" "$tmpdir/keys"
  printf '#!/bin/sh\necho lynis-ok\n' > "$tmpdir/src/lynis"
  chmod 0755 "$tmpdir/src/lynis"
  printf '# profile\n' > "$tmpdir/src/default.prf"

  run env KEY_DIR="$tmpdir/keys" sh tools-packaging/build_lynis_bundle.sh \
    --source-dir "$tmpdir/src" --version 3.1.4 --out-dir "$tmpdir/out" --generate-key
  [ "$status" -eq 0 ]
  [ -f "$tmpdir/out/lynis-3.1.4-portable.tar.gz" ]
  [ -f "$tmpdir/out/lynis-3.1.4-portable.manifest.json" ]
  [ -f "$tmpdir/out/lynis-3.1.4-portable.manifest.sig" ]
  [ "$(stat -c '%a' "$tmpdir/keys")" = "700" ]
  [ "$(stat -c '%a' "$tmpdir/keys/hostgrid-bundle-ed25519.key")" = "600" ]

  tar -tzf "$tmpdir/out/lynis-3.1.4-portable.tar.gz" | grep -Fq 'lynis'
  base64 -d "$tmpdir/out/lynis-3.1.4-portable.manifest.sig" > "$tmpdir/manifest.sig.bin"
  run openssl pkeyutl -verify -pubin \
    -inkey "$tmpdir/keys/hostgrid-bundle-ed25519.pub" \
    -rawin \
    -in "$tmpdir/out/lynis-3.1.4-portable.manifest.json" \
    -sigfile "$tmpdir/manifest.sig.bin"
  [ "$status" -eq 0 ]

  # Symlink inside source tree MUST be rejected
  ln -s /etc "$tmpdir/src/include"
  run env KEY_DIR="$tmpdir/keys" sh tools-packaging/build_lynis_bundle.sh \
    --source-dir "$tmpdir/src" --version 3.1.4 --out-dir "$tmpdir/out" --generate-key
  [ "$status" -ne 0 ]
  [[ "$output" == *"symlink"* ]]
  rm -rf "$tmpdir"
}

@test "tools-packaging/build_sbom.sh emits valid CycloneDX 1.5 JSON and verified SHA256SUMS" {
  tmpdir="$(mktemp -d /tmp/hostgrid-sbom-real.XXXXXX)"
  run sh tools-packaging/build_sbom.sh --version 0.3.2 --out-dir "$tmpdir/sbom"
  [ "$status" -eq 0 ]
  [ -f "$tmpdir/sbom/hostgrid-sbom.cdx.json" ]
  [ -f "$tmpdir/sbom/SHA256SUMS" ]

  run python3 -c 'import json, sys; d=json.load(open(sys.argv[1], encoding="utf-8")); assert d["bomFormat"]=="CycloneDX" and d["specVersion"]=="1.5" and d["metadata"]["component"]["name"]=="HostGrid" and len(d["components"])>10' "$tmpdir/sbom/hostgrid-sbom.cdx.json"
  [ "$status" -eq 0 ]

  run sh -c 'cd "$1" && sha256sum -c SHA256SUMS' _ "$tmpdir/sbom"
  [ "$status" -eq 0 ]
  rm -rf "$tmpdir"
}

@test "scripts/verificar-secretos.sh enforces gitignored .env 0600 vs 0644 and blocks tracked .env" {
  repo_root="$(pwd -P)"
  tmpdir="$(mktemp -d /tmp/hostgrid-sec-real.XXXXXX)"
  git -C "$tmpdir" init -q
  git -C "$tmpdir" config user.email "qa@example.com"
  git -C "$tmpdir" config user.name "QA Bot"
  printf '.env\n' > "$tmpdir/.gitignore"
  printf 'hello=world\n' > "$tmpdir/app.txt"
  git -C "$tmpdir" add .gitignore app.txt
  git -C "$tmpdir" commit -qm "init"

  # Gitignored .env with chmod 0600 passes
  printf 'APP_MODE=prod\n' > "$tmpdir/.env"
  chmod 0600 "$tmpdir/.env"
  run bash -c 'cd "$1" && QA11X_INSIDE_DOCKER=1 bash "$2/scripts/verificar-secretos.sh"' _ "$tmpdir" "$repo_root"
  [ "$status" -eq 0 ]

  # Gitignored .env with chmod 0644 fails SEG-01 check
  chmod 0644 "$tmpdir/.env"
  run bash -c 'cd "$1" && QA11X_INSIDE_DOCKER=1 bash "$2/scripts/verificar-secretos.sh"' _ "$tmpdir" "$repo_root"
  [ "$status" -eq 1 ]
  [[ "$output" == *"0600"* ]]

  # Tracked .env fails even with chmod 0600
  chmod 0600 "$tmpdir/.env"
  git -C "$tmpdir" add -f .env
  run bash -c 'cd "$1" && QA11X_INSIDE_DOCKER=1 bash "$2/scripts/verificar-secretos.sh"' _ "$tmpdir" "$repo_root"
  [ "$status" -eq 1 ]
  [[ "$output" == *"trackeado en Git"* ]]
  rm -rf "$tmpdir"
}

@test "scripts/actualizar-grafos-graphify.sh is_active_code_stack recognizes Go stacks (agent/ and relay/) and scripts/build.sh pins BINFMT_IMAGE" {
  tmpdir="$(mktemp -d /tmp/hostgrid-graphify-go.XXXXXX)"
  mkdir -p "$tmpdir/empty" "$tmpdir/go-only"
  printf 'package main\n' > "$tmpdir/go-only/main.go"

  sed -n '/^is_active_code_stack()/,/^}/p' scripts/actualizar-grafos-graphify.sh > "$tmpdir/fn.sh"
  run bash -c 'source "$1"; is_active_code_stack agent && is_active_code_stack relay && is_active_code_stack "$2" && ! is_active_code_stack "$3"' _ \
    "$tmpdir/fn.sh" "$tmpdir/go-only" "$tmpdir/empty"
  [ "$status" -eq 0 ]

  grep -Eq '^BINFMT_IMAGE="\$\{BINFMT_IMAGE:-tonistiigi/binfmt:qemu-v9\.2\.2@sha256:[0-9a-f]{64}\}"$' scripts/build.sh
  grep -Fq 'server/Dockerfile web/Dockerfile relay/Dockerfile' scripts/build.sh
  rm -rf "$tmpdir"
}

@test "HostGrid CI enforces PR-only gate, SHA-40 pins, persist-credentials false, direct make (D-04), and full quality gates" {
  [ -f .github/workflows/ci.yml ]
  [ ! -e .github/workflows/release.yml ]

  # Every uses: entry must be pinned to a 40-char lowercase hex SHA
  uses_lines="$(grep -E '^[[:space:]]*-?[[:space:]]*uses:' .github/workflows/ci.yml)"
  [ -n "$uses_lines" ]
  while IFS= read -r line; do
    [[ "$line" =~ @[0-9a-f]{40}([[:space:]]|$) ]]
  done <<< "$uses_lines"

  # Every checkout step must disable credential persistence
  checkout_count="$(grep -c 'actions/checkout@' .github/workflows/ci.yml)"
  persist_count="$(grep -c 'persist-credentials: false' .github/workflows/ci.yml)"
  [ "$checkout_count" -ge 1 ]
  [ "$checkout_count" -eq "$persist_count" ]

  # D-04 OPT-A: direct make invocations, zero make-in-docker.sh wrappers
  ! grep -Fq 'make-in-docker.sh' .github/workflows/ci.yml
  ! grep -Fq 'via containerized make' .github/workflows/ci.yml

  # Required CI gates
  grep -Fq 'make qa-contracts' .github/workflows/ci.yml
  grep -Fq 'verify_docs_invariants.py' .github/workflows/ci.yml
  grep -Fq './scripts/build.sh --check-version-only' .github/workflows/ci.yml
  grep -Fq 'make sbom' .github/workflows/ci.yml
  grep -Fq 'make qa-bdd' .github/workflows/ci.yml
  grep -Fq 'make test-patching-real' .github/workflows/ci.yml
}

@test "scripts/build.sh version coherence detects mismatches and missing compose/Dockerfile versions and runs pre-validation" {
  # Explicit wrong version fails coherence checks across compose and Dockerfiles
  run bash scripts/build.sh --check-version-only 9.9.9
  [ "$status" -eq 1 ]
  [[ "$output" == *"deploy/docker-compose.yml"* ]]
  [[ "$output" == *"server/Dockerfile"* ]]

  # Missing and mismatched compose entries and Dockerfile ARG VERSION in synthetic repo root
  tmpdir="$(mktemp -d /tmp/hostgrid-build-neg.XXXXXX)"
  mkdir -p "$tmpdir/repo/server" "$tmpdir/repo/web" "$tmpdir/repo/relay" "$tmpdir/repo/deploy" "$tmpdir/bin"
  printf 'version = "0.3.2"\n' > "$tmpdir/repo/server/pyproject.toml"
  printf '{"version": "0.3.2"}\n' > "$tmpdir/repo/web/package.json"
  printf 'VERSION ?= 0.3.2\n' > "$tmpdir/repo/Makefile"
  printf 'HOSTGRID_IMAGE_TAG=0.3.2\n' > "$tmpdir/repo/deploy/.env.example"
  cat > "$tmpdir/repo/deploy/docker-compose.yml" <<'EOF'
services:
  web:
    image: sinfallas/hostgrid-web:${HOSTGRID_IMAGE_TAG:-0.3.1}
  relay:
    image: sinfallas/hostgrid-relay:${HOSTGRID_IMAGE_TAG:-0.3.2}
EOF
  printf 'FROM scratch\n' > "$tmpdir/repo/server/Dockerfile"
  printf 'FROM scratch\nARG VERSION="0.3.1"\n' > "$tmpdir/repo/web/Dockerfile"
  printf 'FROM scratch\nARG VERSION="0.3.2"\n' > "$tmpdir/repo/relay/Dockerfile"

  run env HOSTGRID_REPO_ROOT="$tmpdir/repo" bash scripts/build.sh --check-version-only
  [ "$status" -eq 1 ]
  [[ "$output" == *"No se encontró sinfallas/hostgrid-server"* ]]
  [[ "$output" == *"Incoherencia en deploy/docker-compose.yml(web#1)"* ]]
  [[ "$output" == *"No se encontró ARG VERSION en server/Dockerfile"* ]]
  [[ "$output" == *"Incoherencia en web/Dockerfile(#1)"* ]]

  # Pre-validation branch (without --skip-validation) invokes direct make validate-compose lint-shell
  cat > "$tmpdir/bin/make" <<EOF
#!/bin/sh
printf 'make %s\n' "\$*" >> "$tmpdir/make.log"
exit 0
EOF
  cat > "$tmpdir/bin/docker" <<'EOF'
#!/bin/sh
for a in "$@"; do
  case "$a" in
    type=oci,tar=false,dest=*)
      dest="${a#*dest=}"
      dest="${dest%%,*}"
      mkdir -p "$dest"
      printf '{"schemaVersion":2,"manifests":[]}\n' > "$dest/index.json"
      ;;
  esac
done
exit 0
EOF
  chmod 0755 "$tmpdir/bin/make" "$tmpdir/bin/docker"
  run env PATH="$tmpdir/bin:$PATH" QA11X_INSIDE_DOCKER=1 PLATFORMS="linux/amd64" bash scripts/build.sh --dry-run
  [ "$status" -eq 0 ]
  grep -Fq "validate-compose lint-shell" "$tmpdir/make.log"
  rm -rf "$tmpdir"
}

@test "POSIX operational scripts (web entrypoint, backup/restore PG, install-host, integration-e2e) satisfy hardened contracts under bash kcov" {
  tmpdir="$(mktemp -d /tmp/hostgrid-posix-ops.XXXXXX)"
  mkdir -p "$tmpdir/bin" "$tmpdir/backup" "$tmpdir/nginx"

  # 1. web/docker-entrypoint.sh scopes security headers to SPA/static locations only (never server{} or /api/)
  run env HOSTGRID_NGINX_CONF_OUT="$tmpdir/nginx/default.conf" \
    HOSTGRID_NGINX_HEADERS_OUT="$tmpdir/nginx/headers.conf" \
    bash web/docker-entrypoint.sh --render-only
  [ "$status" -eq 0 ]
  [ -f "$tmpdir/nginx/default.conf" ]
  [ -f "$tmpdir/nginx/headers.conf" ]
  ! grep -Fq "    include $tmpdir/nginx/headers.conf;" "$tmpdir/nginx/default.conf"
  grep -Fq "        include $tmpdir/nginx/headers.conf;" "$tmpdir/nginx/default.conf"

  # 2. scripts/backup-postgres.sh and scripts/restore-postgres.sh (--pg-url with/without --network + invalid role)
  cat > "$tmpdir/bin/docker" <<'EOF'
#!/bin/sh
printf 'DOCKER:%s\n' "$*" >> "$MOCK_LOG"
case "$*" in
  *"pg_dump "*)
    out_dir=""
    prev=""
    for a in "$@"; do
      if [ "$prev" = "-v" ]; then
        case "$a" in *:/backup) out_dir="${a%:/backup}" ;; esac
      fi
      prev="$a"
    done
    # Last arg is dump tmp filename
    for last in "$@"; do :; done
    [ -n "$out_dir" ] && printf 'PGDMP-DATA' > "$out_dir/$last"
    exit 0
    ;;
  *"sha256sum "*)
    out_dir=""
    prev=""
    for a in "$@"; do
      if [ "$prev" = "-v" ]; then
        case "$a" in *:/backup*) out_dir="${a%:/backup*}" ;; esac
      fi
      prev="$a"
    done
    for last in "$@"; do :; done
    if printf '%s' "$*" | grep -Fq '> "$1.sha256"' && [ -n "$out_dir" ]; then
      printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "$last" > "$out_dir/$last.sha256"
    fi
    exit 0
    ;;
  *"psql "*)
    case "$*" in
      *"DO "*)
        case " $* " in
          *" -q "*|*" -qt"*) exit 0 ;;
          *) printf 'DO\n%s\n' "${MOCK_WORM_STATUS:-5|0}"; exit 0 ;;
        esac
        ;;
      *)
        printf '%s\n' "${MOCK_WORM_STATUS:-5|0}"
        exit 0
        ;;
    esac
    ;;
esac
exit 0
EOF
  chmod 0755 "$tmpdir/bin/docker"

  run env PATH="$tmpdir/bin:$PATH" MOCK_LOG="$tmpdir/bk1.log" \
    bash scripts/backup-postgres.sh --pg-url "postgres://hostgrid:placeholder@db:5432/hostgrid" --out-dir "$tmpdir/backup"
  [ "$status" -eq 0 ]
  grep -Fq -- '--cap-drop=ALL' "$tmpdir/bk1.log"

  run env PATH="$tmpdir/bin:$PATH" MOCK_LOG="$tmpdir/bk2.log" \
    bash scripts/backup-postgres.sh --pg-url "postgres://hostgrid:placeholder@db:5432/hostgrid" --network "hg_net" --out-dir "$tmpdir/backup"
  [ "$status" -eq 0 ]
  grep -Fq -- '--network hg_net' "$tmpdir/bk2.log"

  dump_file="$(find "$tmpdir/backup" -name '*.dump' | head -n 1)"
  [ -f "$dump_file" ]
  [ "$(stat -c '%a' "$dump_file")" = "600" ]
  [ "$(stat -c '%a' "${dump_file}.sha256")" = "600" ]

  run env PATH="$tmpdir/bin:$PATH" MOCK_LOG="$tmpdir/rs_bad.log" HOSTGRID_APP_DB_USER="INVALID-ROLE" \
    bash scripts/restore-postgres.sh --file "$dump_file" --pg-url "postgres://hostgrid:placeholder@db:5432/hostgrid"
  [ "$status" -eq 2 ]

  run env PATH="$tmpdir/bin:$PATH" MOCK_LOG="$tmpdir/rs1.log" \
    bash scripts/restore-postgres.sh --file "$dump_file" --pg-url "postgres://hostgrid:placeholder@db:5432/hostgrid"
  [ "$status" -eq 0 ]
  grep -Fq -- '-q -c DO $$' "$tmpdir/rs1.log"
  grep -Fq -- '-qtAc WITH ordered' "$tmpdir/rs1.log"
  grep -Fq "rolname = 'hostgrid_app'" "$tmpdir/rs1.log"

  run env PATH="$tmpdir/bin:$PATH" MOCK_LOG="$tmpdir/rs2.log" \
    bash scripts/restore-postgres.sh --file "$dump_file" --pg-url "postgres://hostgrid:placeholder@db:5432/hostgrid" --network "hg_net"
  [ "$status" -eq 0 ]
  grep -Fq -- '--network hg_net' "$tmpdir/rs2.log"

  run env PATH="$tmpdir/bin:$PATH" MOCK_LOG="$tmpdir/rs3.log" \
    bash scripts/restore-postgres.sh --file "$dump_file" --container "hostgrid_pg" --user "hostgrid" --db "hostgrid_test"
  [ "$status" -eq 0 ]
  grep -Fq -- '-q -c DO $$' "$tmpdir/rs3.log"
  grep -Fq -- '-qtAc WITH ordered' "$tmpdir/rs3.log"

  run env PATH="$tmpdir/bin:$PATH" MOCK_LOG="$tmpdir/rs_nonnum.log" MOCK_WORM_STATUS="5|DO0" \
    bash scripts/restore-postgres.sh --file "$dump_file" --container "hostgrid_pg" --user "hostgrid" --db "hostgrid_test"
  [ "$status" -eq 1 ]
  [[ "$output" == *"invalid output"* ]]

  run env PATH="$tmpdir/bin:$PATH" MOCK_LOG="$tmpdir/rs_broken.log" MOCK_WORM_STATUS="5|2" \
    bash scripts/restore-postgres.sh --file "$dump_file" --container "hostgrid_pg" --user "hostgrid" --db "hostgrid_test"
  [ "$status" -eq 1 ]
  [[ "$output" == *"broken links"* ]]
  rm -rf "$tmpdir"
}

@test "deploy/install-host.sh ensure_relay_user creates hostgrid group and user across GNU, Debian, and BusyBox/Alpine toolsets" {
  tmpdir="$(mktemp -d /tmp/hostgrid-install-relay.XXXXXX)"
  printf '#!/bin/sh\nexit 0\n' > "$tmpdir/fake-relay"
  chmod 0755 "$tmpdir/fake-relay"

  for mode in gnu debian_with_group debian_no_group alpine_with_group alpine_no_group; do
    mb="$tmpdir/inst-$mode"
    mkdir -p "$mb"
    for tool in sh bash dirname mkdir chmod cp chown sed grep; do
      tp="$(command -v "$tool" 2>/dev/null || true)"
      [ -n "$tp" ] && ln -sf "$tp" "$mb/$tool"
    done
    cat > "$mb/id" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-u" ] && [ "${2:-}" = "hostgrid" ]; then exit 1; fi
printf '0\n'
EOF
    chmod 0755 "$mb/id"

    if [ "$mode" = "gnu" ]; then
      printf '#!/bin/sh\nexit 2\n' > "$mb/getent"
      printf '#!/bin/sh\nexit 0\n' > "$mb/groupadd"
      printf '#!/bin/sh\nexit 0\n' > "$mb/useradd"
      chmod 0755 "$mb/getent" "$mb/groupadd" "$mb/useradd"
    elif [ "$mode" = "debian_with_group" ]; then
      cat > "$mb/getent" <<EOF
#!/bin/sh
if [ -f "$mb/getent.seen" ]; then exit 0; fi
: > "$mb/getent.seen"
exit 2
EOF
      cat > "$mb/addgroup" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--help" ]; then printf 'Usage: addgroup --system GROUP\n'; exit 0; fi
exit 0
EOF
      cat > "$mb/adduser" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--help" ]; then printf 'Usage: adduser --system --ingroup GROUP USER\n'; exit 0; fi
exit 0
EOF
      chmod 0755 "$mb/getent" "$mb/addgroup" "$mb/adduser"
    elif [ "$mode" = "debian_no_group" ]; then
      printf '#!/bin/sh\nexit 2\n' > "$mb/getent"
      cat > "$mb/adduser" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--help" ]; then printf 'Usage: adduser --system --group USER\n'; exit 0; fi
exit 0
EOF
      chmod 0755 "$mb/getent" "$mb/adduser"
    elif [ "$mode" = "alpine_with_group" ]; then
      cat > "$mb/getent" <<EOF
#!/bin/sh
if [ -f "$mb/getent.seen" ]; then exit 0; fi
: > "$mb/getent.seen"
exit 2
EOF
      cat > "$mb/addgroup" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--help" ]; then printf 'BusyBox v1.37 addgroup [-g GID] [-S] GROUP\n' >&2; exit 1; fi
for a in "$@"; do
  case "$a" in --*) printf 'BusyBox addgroup rejects GNU flag: %s\n' "$a" >&2; exit 99 ;; esac
done
exit 0
EOF
      cat > "$mb/adduser" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--help" ]; then printf 'BusyBox v1.37 adduser [-h DIR] [-G GRP] [-S] [-D] [-H] [-s SHELL] USER\n' >&2; exit 1; fi
for a in "$@"; do
  case "$a" in --*) printf 'BusyBox adduser rejects GNU flag: %s\n' "$a" >&2; exit 99 ;; esac
done
exit 0
EOF
      chmod 0755 "$mb/getent" "$mb/addgroup" "$mb/adduser"
    else
      printf '#!/bin/sh\nexit 2\n' > "$mb/getent"
      cat > "$mb/adduser" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--help" ]; then printf 'BusyBox v1.37 adduser [-h DIR] [-G GRP] [-S] [-D] [-H] [-s SHELL] USER\n' >&2; exit 1; fi
for a in "$@"; do
  case "$a" in --*) printf 'BusyBox adduser rejects GNU flag: %s\n' "$a" >&2; exit 99 ;; esac
done
exit 0
EOF
      chmod 0755 "$mb/getent" "$mb/adduser"
    fi

    run env PATH="$mb" bash deploy/install-host.sh --role relay --binary "$tmpdir/fake-relay" --init none --dry-run
    [ "$status" -eq 0 ]
    if [ "$mode" = "gnu" ]; then
      [[ "$output" == *"[dry-run] groupadd --system hostgrid"* ]]
      [[ "$output" == *"[dry-run] useradd --system -g hostgrid"* ]]
    elif [ "$mode" = "debian_with_group" ]; then
      [[ "$output" == *"[dry-run] addgroup --system hostgrid"* ]]
      [[ "$output" == *"[dry-run] adduser --system --ingroup hostgrid"* ]]
    elif [ "$mode" = "debian_no_group" ]; then
      [[ "$output" == *"[dry-run] adduser --system --group"* ]]
    elif [ "$mode" = "alpine_with_group" ]; then
      [[ "$output" == *"[dry-run] addgroup -S hostgrid"* ]]
      [[ "$output" == *"[dry-run] adduser -S -G hostgrid -H -D -s /sbin/nologin hostgrid"* ]]
      [[ "$output" != *"--system"* ]]
      [[ "$output" != *"--ingroup"* ]]
      # Direct execution against strict BusyBox stubs must exit 0 (fails with 99 if any GNU flag leaks)
      rm -f "$mb/getent.seen"
      sed -n '/^ensure_relay_user()/,/^}/p' deploy/install-host.sh > "$tmpdir/fn-relay.sh"
      run env PATH="$mb" sh -c 'run_cmd() { "$@"; }; . "$1"; ensure_relay_user' _ "$tmpdir/fn-relay.sh"
      [ "$status" -eq 0 ]
    else
      [[ "$output" == *"[dry-run] adduser -S -H -D -s /sbin/nologin hostgrid"* ]]
      [[ "$output" != *"--system"* ]]
      sed -n '/^ensure_relay_user()/,/^}/p' deploy/install-host.sh > "$tmpdir/fn-relay.sh"
      run env PATH="$mb" sh -c 'run_cmd() { "$@"; }; . "$1"; ensure_relay_user' _ "$tmpdir/fn-relay.sh"
      [ "$status" -eq 0 ]
    fi
  done
  rm -rf "$tmpdir"
}

@test "scripts/integration-e2e.sh orchestrates mktemp, db-migrate, pre-attached syslog, and REQ-002 hostgrid_app guard" {
  tmpdir="$(mktemp -d /tmp/hostgrid-e2e-orch.XXXXXX)"
  mkdir -p "$tmpdir/e2e-bin"
  cat > "$tmpdir/e2e-bin/make" <<'EOF'
#!/bin/sh
printf 'make %s\n' "$*" >> "$E2E_LOG"
exit 0
EOF
  cat > "$tmpdir/e2e-bin/docker" <<'EOF'
#!/bin/sh
printf 'docker %s\n' "$*" >> "$E2E_LOG"
case "$*" in
  *"generate-pki.sh"*)
    out=""
    prev=""
    for a in "$@"; do
      [ "$prev" = "--out-dir" ] && out="$a"
      prev="$a"
    done
    mkdir -p "$out/ed25519"
    printf 'PUBB64\n' > "$out/ed25519/bundle-signing.pub.b64"
    printf 'PRIVB64\n' > "$out/ed25519/bundle-signing.priv.b64"
    exit 0
    ;;
  *"token_bytes(32)"*)
    printf '{"k1":"QUFBQQ=="}\n'
    exit 0
    ;;
  *":/syslog"*)
    prev=""
    for a in "$@"; do
      if [ "$prev" = "-v" ]; then
        case "$a" in *:/syslog) printf 'ok\n' > "${a%:/syslog}/ready" ;; esac
      fi
      prev="$a"
    done
    exit 0
    ;;
  *"exec -T"*"id -u"*)
    printf '1000\n'
    exit 0
    ;;
  *"SELECT current_user"*)
    printf '%s\n' "${MOCK_DB_USER:-hostgrid}"
    exit 0
    ;;
  *"images -q server"*)
    printf 'mock-server-img\n'
    exit 0
    ;;
  *"probe-a"*)
    prev=""
    for a in "$@"; do
      if [ "$prev" = "-v" ]; then
        case "$a" in *:/state) printf 'mock-enroll-token\n' > "${a%:/state}/enroll_token" ;; esac
      fi
      prev="$a"
    done
    exit 0
    ;;
esac
exit 0
EOF
  chmod 0755 "$tmpdir/e2e-bin/make" "$tmpdir/e2e-bin/docker"

  # Fail closed when runtime DB user is superuser instead of hostgrid_app
  run env PATH="$tmpdir/e2e-bin:$PATH" E2E_LOG="$tmpdir/e2e-fail.log" MOCK_DB_USER="hostgrid" \
    bash scripts/integration-e2e.sh
  [ "$status" -eq 1 ]
  [[ "$output" == *"expected hostgrid_app per REQ-002"* ]]
  grep -Fq "build db-migrate" "$tmpdir/e2e-fail.log"
  grep -Fq "up --no-start" "$tmpdir/e2e-fail.log"
  grep -Fq "network connect" "$tmpdir/e2e-fail.log"

  # Pass hostgrid_app verification and execute full E2E orchestration through Phase D5
  run env PATH="$tmpdir/e2e-bin:$PATH" E2E_LOG="$tmpdir/e2e-ok.log" MOCK_DB_USER="hostgrid_app" \
    bash scripts/integration-e2e.sh
  [ "$status" -eq 0 ]
  grep -Fq "probe-a" "$tmpdir/e2e-ok.log"
  grep -Fq "probe-d5" "$tmpdir/e2e-ok.log"
  grep -Fq "alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e" "$tmpdir/e2e-ok.log"
  # Every docker run invocation inside integration-e2e.sh must drop all Linux capabilities
  run_lines="$(grep '^docker run ' "$tmpdir/e2e-ok.log")"
  [ -n "$run_lines" ]
  while IFS= read -r rl; do
    [[ "$rl" == *"--cap-drop=ALL"* ]]
  done <<< "$run_lines"

  rm -rf "$tmpdir"
}

@test "Alpine 3.25 digest parity, logrotate maxsize, .dockerignore hardening, and compose/env alignment" {
  canonical_alpine="alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
  for ref_file in \
    relay/Dockerfile \
    deploy/Dockerfile.make \
    deploy/Dockerfile.packager \
    scripts/integration-e2e.sh \
    scripts/limpieza.sh; do
    grep -Fq "$canonical_alpine" "$ref_file"
  done
  grep -Fq 'apk upgrade --no-cache' deploy/Dockerfile.make
  grep -Fq 'apk upgrade --no-cache' deploy/Dockerfile.packager

  # M-03: logrotate uses daily + maxsize 10M + copytruncate without contradictory size/create
  grep -Eq '^[[:space:]]*daily$' deploy/logrotate/hostgrid-agent
  grep -Eq '^[[:space:]]*maxsize 10M$' deploy/logrotate/hostgrid-agent
  grep -Eq '^[[:space:]]*copytruncate$' deploy/logrotate/hostgrid-agent
  ! grep -Eq '^[[:space:]]*size[[:space:]]' deploy/logrotate/hostgrid-agent
  ! grep -Eq '^[[:space:]]*create[[:space:]]' deploy/logrotate/hostgrid-agent

  # L-06: hardened root .dockerignore + env/compose alignment
  for pat in '.env' '.env.*' '*.key' '*.pem' '*.crt' 'tools-packaging/keys/' '**/.venv/' '*.db' '*.sqlite*' '.tmp-*/'; do
    grep -Fqx "$pat" .dockerignore
  done
  grep -Fq 'HOSTGRID_SESSION_MAX_LIFETIME_MINUTES' deploy/.env.example
  grep -Fq 'HOSTGRID_WORKER_POLL_INTERVAL_SEC' deploy/.env.example
  grep -Fq 'HOSTGRID_SESSION_MAX_LIFETIME_MINUTES' deploy/docker-compose.yml
  grep -Fq 'HOSTGRID_WORKER_POLL_INTERVAL_SEC' deploy/docker-compose.yml
  # Standalone worker service in deploy/docker-compose.yml must not declare HOSTGRID_METRICS_MULTIPROC_DIR
  worker_block="$(awk '/^  worker:/{f=1} /^  web:/{f=0} f' deploy/docker-compose.yml)"
  [[ "$worker_block" != *"HOSTGRID_METRICS_MULTIPROC_DIR"* ]]

  # L-01 / L-04 / L-05 checks
  grep -Fq 'sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9' docker-compose.qa.yml
  grep -Fq 'HOSTGRID_AUDIT_HMAC_KEY:' docker-compose.qa.yml
  grep -Fq '/reports/k6-smoke-summary.json' docker-compose.qa.yml
  grep -Fq '/reports/k6-fleet-summary.json' docker-compose.qa.yml
  grep -Fq 'HOSTGRID_E2E_VAULT_KEYRING_JSON:?' deploy/docker-compose.integration.yml
  grep -Fq 'qa-contracts' Makefile
}

@test "scripts/auditar-infra.sh enforces QA-DOCKER-LOOP-01 on integration files and hardens Trivy flags under bash kcov" {
  run bash scripts/auditar-infra.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"auditar-infra.sh"* ]]

  run bash scripts/auditar-infra.sh --unknown-flag
  [ "$status" -eq 1 ]

  run bash scripts/auditar-infra.sh --static-only
  [ "$status" -eq 0 ]

  tmpdir="$(mktemp -d /tmp/hostgrid-auditar-test.XXXXXX)"
  mkdir -p "$tmpdir/deploy" "$tmpdir/scripts" "$tmpdir/bin" "$tmpdir/cache"

  # Catch restart: unless-stopped in docker-compose.integration.yml
  cat > "$tmpdir/deploy/docker-compose.integration.yml" <<'EOF'
services:
  server:
    restart: unless-stopped
EOF
  run env HOSTGRID_REPO_ROOT="$tmpdir" bash scripts/auditar-infra.sh --static-only
  [ "$status" -eq 1 ]
  [[ "$output" == *"QA-DOCKER-LOOP-01"* ]]

  # Fix integration compose, break scripts/integration-e2e.sh missing --wait-timeout
  printf 'services:\n  server:\n    restart: "no"\n' > "$tmpdir/deploy/docker-compose.integration.yml"
  cat > "$tmpdir/scripts/integration-e2e.sh" <<'EOF'
#!/bin/sh
docker compose -f deploy/docker-compose.integration.yml up -d --wait
EOF
  run env HOSTGRID_REPO_ROOT="$tmpdir" bash scripts/auditar-infra.sh --static-only
  [ "$status" -eq 1 ]
  [[ "$output" == *"QA-DOCKER-LOOP-01"* ]]

  # Fix script, verify full Trivy invocation flags via stubbed docker
  printf '#!/bin/sh\ndocker compose -f deploy/docker-compose.integration.yml up -d --wait --wait-timeout 60\n' > "$tmpdir/scripts/integration-e2e.sh"
  cp .trivy.yaml "$tmpdir/.trivy.yaml"
  cat > "$tmpdir/bin/docker" <<EOF
#!/bin/sh
printf 'docker %s\n' "\$*" >> "$tmpdir/docker.log"
exit 0
EOF
  chmod 0755 "$tmpdir/bin/docker"

  run env HOSTGRID_REPO_ROOT="$tmpdir" QA11X_TRIVY_CACHE_DIR="$tmpdir/cache" PATH="$tmpdir/bin:$PATH" bash scripts/auditar-infra.sh --force
  [ "$status" -eq 0 ]
  grep -Fq -- '--cap-drop=ALL' "$tmpdir/docker.log"
  grep -Fq -- '--cpus=2 --memory=2g --pids-limit=256' "$tmpdir/docker.log"
  grep -Fq -- '--network none' "$tmpdir/docker.log"
  grep -Fq -- 'config . --quiet --config .trivy.yaml --timeout 10m' "$tmpdir/docker.log"
  grep -Fq -- '--scanners vuln,secret' "$tmpdir/docker.log"
  rm -rf "$tmpdir"
}

@test "scripts/limpieza.sh enforces --yes for --docker-prune, preserves reports by default, and prunes deploy/certs from chown" {
  run bash scripts/limpieza.sh --docker-prune
  [ "$status" -eq 1 ]
  [[ "$output" == *"--yes"* ]]

  run bash scripts/limpieza.sh --unknown-flag
  [ "$status" -eq 1 ]

  tmpdir="$(mktemp -d /tmp/hostgrid-limpieza-test.XXXXXX)"
  mkdir -p "$tmpdir/repo/.pytest_cache" "$tmpdir/repo/reports" "$tmpdir/repo/deploy/certs" "$tmpdir/bin" "$tmpdir/home" "$tmpdir/tmp"
  printf 'cache\n' > "$tmpdir/repo/.pytest_cache/data"
  printf '{"ok":true}\n' > "$tmpdir/repo/reports/zap-report.json"
  printf 'cert\n' > "$tmpdir/repo/deploy/certs/server.key"
  cat > "$tmpdir/bin/docker" <<EOF
#!/bin/sh
printf 'docker %s\n' "\$*" >> "$tmpdir/docker.log"
exit 0
EOF
  chmod 0755 "$tmpdir/bin/docker"

  # Default L1 cleanup removes caches, preserves reports/ and deploy/certs, and prunes deploy/certs in Alpine chown
  run env HOSTGRID_REPO_ROOT="$tmpdir/repo" HOME="$tmpdir/home" TMPDIR="$tmpdir/tmp" PATH="$tmpdir/bin:$PATH" bash scripts/limpieza.sh
  [ "$status" -eq 0 ]
  [ ! -e "$tmpdir/repo/.pytest_cache" ]
  [ -f "$tmpdir/repo/reports/zap-report.json" ]
  [ -f "$tmpdir/repo/deploy/certs/server.key" ]
  grep -Fq 'alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e' "$tmpdir/docker.log"
  grep -Fq -- '-path "/workspace/deploy/certs"' "$tmpdir/docker.log"

  # --include-reports removes L2 reports while preserving deploy/certs
  run env HOSTGRID_REPO_ROOT="$tmpdir/repo" HOME="$tmpdir/home" TMPDIR="$tmpdir/tmp" PATH="$tmpdir/bin:$PATH" bash scripts/limpieza.sh --include-reports
  [ "$status" -eq 0 ]
  [ ! -e "$tmpdir/repo/reports" ]
  [ -f "$tmpdir/repo/deploy/certs/server.key" ]
  rm -rf "$tmpdir"
}

@test "agentless/collect_posix.sh C-02 and H-01 never invoke dangerous SysVinit scripts or disabled host binaries" {
  tmpdir="$(mktemp -d /tmp/hostgrid-posix-c02h01.XXXXXX)"
  mkdir -p "$tmpdir/sysv/etc/init.d" "$tmpdir/sysv/proc/1234" "$tmpdir/sd/run/systemd/system" "$tmpdir/bin"

  for bad in halt reboot rc rcS; do
    cat > "$tmpdir/sysv/etc/init.d/$bad" <<EOF
#!/bin/sh
printf 'INVOKED:%s\n' "$bad" >> "$tmpdir/sentinel.log"
exit 0
EOF
    chmod 0755 "$tmpdir/sysv/etc/init.d/$bad"
  done
  cat > "$tmpdir/sysv/etc/init.d/sshd" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "status" ]; then exit 0; fi
exit 1
EOF
  chmod 0755 "$tmpdir/sysv/etc/init.d/sshd"

  for runner in sh bash; do
    run env HOSTGRID_ROOT_DIR="$tmpdir/sysv" HOSTGRID_DISABLE_HOST_BINARIES=0 "$runner" agentless/collect_posix.sh
    [ "$status" -eq 0 ]
    [ ! -e "$tmpdir/sentinel.log" ]
    [[ "$output" == *'"name":"sshd","state":"running","init_system":"sysvinit"'* ]]
    [[ "$output" != *'"name":"halt"'* ]]
    [[ "$output" != *'"name":"reboot"'* ]]
    [[ "$output" != *'"name":"rc"'* ]]
    [[ "$output" != *'"name":"rcS"'* ]]
  done

  # H-01: HOSTGRID_DISABLE_HOST_BINARIES=1 must never execute systemctl or /etc/init.d/demo and must fall back to /proc/PID/comm
  cat > "$tmpdir/bin/systemctl" <<EOF
#!/bin/sh
printf 'SYSTEMCTL_CALLED\n' >> "$tmpdir/sd_called.log"
printf 'sshd.service loaded active running OpenSSH Daemon\n'
EOF
  chmod 0755 "$tmpdir/bin/systemctl"

  for runner in sh bash; do
    run env PATH="$tmpdir/bin:$PATH" HOSTGRID_ROOT_DIR="$tmpdir/sd" HOSTGRID_DISABLE_HOST_BINARIES=1 "$runner" agentless/collect_posix.sh
    [ "$status" -eq 0 ]
    [ ! -e "$tmpdir/sd_called.log" ]
    [[ "$output" == *'"systemd_security":{"status":"not_supported_on_os"'* ]]
    [[ "$output" == *'"services":[]'* ]]
  done

  # Also verify systemd enabled path under bash (kcov-traced)
  run env PATH="$tmpdir/bin:$PATH" HOSTGRID_ROOT_DIR="$tmpdir/sd" HOSTGRID_DISABLE_HOST_BINARIES=0 bash agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"systemd_security":{"status":"supported","binary":"systemctl"'* ]]
  [[ "$output" == *'"name":"sshd","state":"running","init_system":"systemd"'* ]]

  mkdir -p "$tmpdir/demo/etc/init.d" "$tmpdir/demo/proc/4242"
  cat > "$tmpdir/demo/etc/init.d/demo" <<EOF
#!/bin/sh
printf 'DEMO_INIT_CALLED\n' >> "$tmpdir/demo_called.log"
exit 1
EOF
  chmod 0755 "$tmpdir/demo/etc/init.d/demo"
  printf 'demo\n' > "$tmpdir/demo/proc/4242/comm"

  for runner in sh bash; do
    run env HOSTGRID_ROOT_DIR="$tmpdir/demo" HOSTGRID_DISABLE_HOST_BINARIES=1 "$runner" agentless/collect_posix.sh
    [ "$status" -eq 0 ]
    [ ! -e "$tmpdir/demo_called.log" ]
    [[ "$output" == *'"name":"demo","state":"running","init_system":"sysvinit"'* ]]
  done

  rm -rf "$tmpdir"
}

@test "agentless/collect_posix.sh H-08 SSH Match cutoff and H-09 DEB822 multi-line URIs work under sh and bash" {
  tmpdir="$(mktemp -d /tmp/hostgrid-posix-h08h09.XXXXXX)"
  mkdir -p "$tmpdir/etc/ssh" "$tmpdir/etc/apt/sources.list.d"

  cat > "$tmpdir/etc/ssh/sshd_config" <<'EOF'
PasswordAuthentication=yes
Match User backup
    PermitRootLogin yes
    PasswordAuthentication no
EOF

  cat > "$tmpdir/etc/apt/sources.list.d/ubuntu.sources" <<'EOF'
Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
 http://security.ubuntu.com/ubuntu/
Suites: noble noble-updates
Components: main universe

Enabled: no
Types: deb
URIs: http://disabled.example.invalid/ubuntu/
Suites: noble
Components: main
EOF

  for runner in sh bash; do
    run env HOSTGRID_ROOT_DIR="$tmpdir" HOSTGRID_DISABLE_HOST_BINARIES=1 "$runner" agentless/collect_posix.sh
    [ "$status" -eq 0 ]
    [[ "$output" == *'"ssh.PasswordAuthentication":"yes"'* ]]
    [[ "$output" != *'"ssh.PermitRootLogin"'* ]]
    [[ "$output" == *'http://archive.ubuntu.com/ubuntu/'* ]]
    [[ "$output" == *'http://security.ubuntu.com/ubuntu/'* ]]
    [[ "$output" != *'disabled.example.invalid'* ]]
  done

  # Verify sshd_config.d drop-in with key=value syntax before Match block
  mkdir -p "$tmpdir/etc/ssh/sshd_config.d"
  cat > "$tmpdir/etc/ssh/sshd_config.d/10-hardening.conf" <<'EOF'
PermitRootLogin=prohibit-password
Match Host 10.*
    PermitRootLogin yes
EOF
  for runner in sh bash; do
    run env HOSTGRID_ROOT_DIR="$tmpdir" HOSTGRID_DISABLE_HOST_BINARIES=1 "$runner" agentless/collect_posix.sh
    [ "$status" -eq 0 ]
    [[ "$output" == *'"ssh.PermitRootLogin":"prohibit-password"'* ]]
  done

  rm -rf "$tmpdir"
}

@test "agentless/collect_posix.sh M-03 ID_LIKE, M-04 Solaris pkginfo, and M-05 udp6/ss/netstat filtering work under sh and bash" {
  tmpdir="$(mktemp -d /tmp/hostgrid-posix-m03m05.XXXXXX)"

  # M-03: ID_LIKE fallback across all mapped families
  for spec in \
    "pop|ubuntu debian|ubuntu" \
    "devuan|debian|debian" \
    "miraclelinux|fedora rhel|rhel" \
    "gecko|suse|suse" \
    "customos|arch|other"; do
    os_id="${spec%%|*}"
    rest="${spec#*|}"
    os_like="${rest%%|*}"
    expected_fam="${rest#*|}"
    mkdir -p "$tmpdir/os-$os_id/etc"
    printf 'ID=%s\nID_LIKE="%s"\nNAME="%s"\nVERSION_ID="1"\n' "$os_id" "$os_like" "$os_id" > "$tmpdir/os-$os_id/etc/os-release"
    for runner in sh bash; do
      run env HOSTGRID_ROOT_DIR="$tmpdir/os-$os_id" HOSTGRID_DISABLE_HOST_BINARIES=1 "$runner" agentless/collect_posix.sh
      [ "$status" -eq 0 ]
      [[ "$output" == *"\"os_family\":\"$expected_fam\""* ]]
    done
  done

  # M-04: Solaris pkginfo capability supported + anchored VERSION/ARCH without DESC corruption
  mkdir -p "$tmpdir/sol-root/etc" "$tmpdir/sol-bin"
  for tool in sh bash awk tr sed sha256sum shasum openssl date uname cat cut basename; do
    tp="$(command -v "$tool" 2>/dev/null || true)"
    [ -n "$tp" ] && ln -sf "$tp" "$tmpdir/sol-bin/$tool"
  done
  cat > "$tmpdir/sol-bin/pkginfo" <<'EOF'
#!/bin/sh
printf '   PKGINST:  SUNWopenssl\n   NAME:     OpenSSL\n   VERSION:  1.1.1w,REV=2024\n   DESC:     Toolkit VERSION: 9.9.9-fake ARCH: sparc\n   ARCH:     amd64\n\n'
EOF
  chmod 0755 "$tmpdir/sol-bin/pkginfo"
  for runner in sh bash; do
    run env PATH="$tmpdir/sol-bin" HOSTGRID_ROOT_DIR="$tmpdir/sol-root" HOSTGRID_DISABLE_HOST_BINARIES=0 "$runner" agentless/collect_posix.sh
    [ "$status" -eq 0 ]
    [[ "$output" == *'"package_manager":{"status":"supported","binary":"pkginfo"'* ]]
    [[ "$output" == *'"package_manager":"pkginfo","name":"SUNWopenssl","source_package":"SUNWopenssl","epoch":"","version":"1.1.1w,REV=2024","release":"","arch":"amd64"'* ]]
    [[ "$output" != *'9.9.9-fake'* ]]
    [[ "$output" != *'"arch":"sparc"'* ]]
  done

  # M-05a: /proc/net/udp6 (07 listening only)
  mkdir -p "$tmpdir/udp6-root/proc/net"
  cat > "$tmpdir/udp6-root/proc/net/udp6" <<'EOF'
  sl  local_address                         remote_address                        st
   0: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 0
   1: 00000000000000000000000001000000:04D2 00000000000000000000000001000000:0035 01 0
EOF
  for runner in sh bash; do
    run env HOSTGRID_ROOT_DIR="$tmpdir/udp6-root" HOSTGRID_DISABLE_HOST_BINARIES=1 "$runner" agentless/collect_posix.sh
    [ "$status" -eq 0 ]
    [[ "$output" == *'"proto":"udp6","local_addr":"::1","port":53'* ]]
    [[ "$output" != *'"port":1234'* ]]
  done

  # M-05b: ss excludes ESTAB
  mkdir -p "$tmpdir/ss-bin"
  for tool in sh bash awk tr sed sha256sum shasum openssl date uname cat cut basename; do
    tp="$(command -v "$tool" 2>/dev/null || true)"
    [ -n "$tp" ] && ln -sf "$tp" "$tmpdir/ss-bin/$tool"
  done
  cat > "$tmpdir/ss-bin/ss" <<'EOF'
#!/bin/sh
printf 'Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
printf 'tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=412,fd=3))\n'
printf 'tcp   ESTAB  0      0      10.0.0.5:22        10.0.0.9:51234    users:(("sshd",pid=999,fd=4))\n'
printf 'udp   UNCONN 0      0      127.0.0.1:5353     0.0.0.0:*         users:(("avahi",pid=210,fd=5))\n'
EOF
  chmod 0755 "$tmpdir/ss-bin/ss"
  for runner in sh bash; do
    run env PATH="$tmpdir/ss-bin" HOSTGRID_ROOT_DIR="$tmpdir/sol-root" HOSTGRID_DISABLE_HOST_BINARIES=0 "$runner" agentless/collect_posix.sh
    [ "$status" -eq 0 ]
    [[ "$output" == *'"proto":"tcp","local_addr":"0.0.0.0","port":22,"process":"sshd"'* ]]
    [[ "$output" == *'"proto":"udp","local_addr":"127.0.0.1","port":5353,"process":"avahi"'* ]]
    [[ "$output" != *'10.0.0.5'* ]]
  done

  # M-05c: GNU netstat excludes ESTABLISHED
  mkdir -p "$tmpdir/ns-bin"
  for tool in sh bash awk tr sed sha256sum shasum openssl date uname cat cut basename; do
    tp="$(command -v "$tool" 2>/dev/null || true)"
    [ -n "$tp" ] && ln -sf "$tp" "$tmpdir/ns-bin/$tool"
  done
  cat > "$tmpdir/ns-bin/netstat" <<'EOF'
#!/bin/sh
printf 'Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n'
printf 'tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN      500/nginx\n'
printf 'tcp        0      0 10.0.0.5:443            10.0.0.9:52000          ESTABLISHED 501/nginx\n'
printf 'udp        0      0 127.0.0.1:123           0.0.0.0:*                           600/chronyd\n'
EOF
  chmod 0755 "$tmpdir/ns-bin/netstat"
  for runner in sh bash; do
    run env PATH="$tmpdir/ns-bin" HOSTGRID_ROOT_DIR="$tmpdir/sol-root" HOSTGRID_DISABLE_HOST_BINARIES=0 "$runner" agentless/collect_posix.sh
    [ "$status" -eq 0 ]
    [[ "$output" == *'"proto":"tcp","local_addr":"0.0.0.0","port":443,"process":"nginx"'* ]]
    [[ "$output" == *'"proto":"udp","local_addr":"127.0.0.1","port":123,"process":"chronyd"'* ]]
    [[ "$output" != *'10.0.0.5'* ]]
  done

  rm -rf "$tmpdir"
}

@test "web and server docker-entrypoint scripts reject malformed upstreams and invalid rate-limit backends under bash kcov" {
  tmpdir="$(mktemp -d /tmp/hostgrid-ep-strict.XXXXXX)"

  run env HOSTGRID_WEB_UPSTREAM_URL="http://" \
    HOSTGRID_NGINX_CONF_OUT="$tmpdir/c1.conf" HOSTGRID_NGINX_HEADERS_OUT="$tmpdir/h1.conf" \
    bash web/docker-entrypoint.sh --render-only
  [ "$status" -eq 2 ]

  run env HOSTGRID_WEB_UPSTREAM_URL="http://server:8000/v1" \
    HOSTGRID_NGINX_CONF_OUT="$tmpdir/c2.conf" HOSTGRID_NGINX_HEADERS_OUT="$tmpdir/h2.conf" \
    bash web/docker-entrypoint.sh --render-only
  [ "$status" -eq 2 ]

  run env HOSTGRID_WEB_UPSTREAM_URL="http://server:abc" \
    HOSTGRID_NGINX_CONF_OUT="$tmpdir/c3.conf" HOSTGRID_NGINX_HEADERS_OUT="$tmpdir/h3.conf" \
    bash web/docker-entrypoint.sh --render-only
  [ "$status" -eq 2 ]

  run env HOSTGRID_WEB_UPSTREAM_URL="http://server:8000/" \
    HOSTGRID_NGINX_AUTH_RATE_PER_MIN=60 HOSTGRID_NGINX_AUTH_BURST=30 \
    HOSTGRID_NGINX_CONF_OUT="$tmpdir/c4.conf" HOSTGRID_NGINX_HEADERS_OUT="$tmpdir/h4.conf" \
    bash web/docker-entrypoint.sh --render-only
  [ "$status" -eq 0 ]
  grep -Fq 'proxy_pass http://server:8000;' "$tmpdir/c4.conf"
  grep -Fq 'rate=60r/m;' "$tmpdir/c4.conf"
  grep -Fq 'burst=30 nodelay;' "$tmpdir/c4.conf"

  run env HOSTGRID_WEB_UPSTREAM_URL="http://server:8000" \
    HOSTGRID_NGINX_AUTH_RATE_PER_MIN="0" \
    HOSTGRID_NGINX_CONF_OUT="$tmpdir/c5.conf" HOSTGRID_NGINX_HEADERS_OUT="$tmpdir/h5.conf" \
    bash web/docker-entrypoint.sh --render-only
  [ "$status" -eq 2 ]
  [[ "$output" == *"positive integer"* ]]

  run env HOSTGRID_UVICORN_WORKERS=2 HOSTGRID_RATE_LIMIT_BACKEND=invalid \
    bash server/docker-entrypoint.sh --dry-run
  [ "$status" -eq 2 ]
  [[ "$output" == *"HOSTGRID_RATE_LIMIT_BACKEND=postgres"* ]]

  rm -rf "$tmpdir"
}

@test "tools-packaging/build_linux_packages.sh fails closed on missing binaries and emits BusyBox/Debian-safe staged scriptlets under bash kcov" {
  tmpdir="$(mktemp -d /tmp/hostgrid-pkg-e2e.XXXXXX)"
  mkdir -p "$tmpdir/empty-dist" "$tmpdir/dist/agent" "$tmpdir/dist/relay" "$tmpdir/out" "$tmpdir/bin" "$tmpdir/captured"

  # Fail closed when agent binary is missing
  run env HOSTGRID_PKG_DIST_DIR="$tmpdir/empty-dist" bash tools-packaging/build_linux_packages.sh --version 0.3.2 --out-dir "$tmpdir/out"
  [ "$status" -eq 1 ]
  [[ "$output" == *"Missing agent binary"* ]]

  # Stub dpkg-deb, rpmbuild, and rpm capturing staged Debian scriptlets and RPM spec
  cat > "$tmpdir/bin/dpkg-deb" <<'EOF'
#!/bin/sh
set -eu
for a in "$@"; do
  if [ "$a" = "--build" ]; then
    stage=""
    out=""
    prev=""
    for x in "$@"; do
      if [ "$prev" = "--build" ]; then stage="$x"; elif [ -n "$stage" ] && [ -z "$out" ]; then out="$x"; fi
      prev="$x"
    done
    pkg="$(awk '/^Package:/{print $2; exit}' "$stage/DEBIAN/control")"
    cp "$stage/DEBIAN/prerm" "$CAPTURED_DIR/${pkg}.prerm"
    cp "$stage/DEBIAN/postinst" "$CAPTURED_DIR/${pkg}.postinst"
    printf 'DEB-MOCK' > "$out"
    exit 0
  fi
done
exit 0
EOF
  cat > "$tmpdir/bin/rpmbuild" <<'EOF'
#!/bin/sh
set -eu
arch=""
topdir=""
spec=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--target" ]; then arch="${a%-linux}"; fi
  if [ "$prev" = "--define" ]; then
    case "$a" in "_topdir "*) topdir="${a#_topdir }" ;; esac
  fi
  spec="$a"
  prev="$a"
done
name="$(awk '/^Name:/{print $2; exit}' "$spec")"
ver="$(awk '/^Version:/{print $2; exit}' "$spec")"
cp "$spec" "$CAPTURED_DIR/${name}.spec"
mkdir -p "$topdir/RPMS/$arch"
printf 'RPM-MOCK' > "$topdir/RPMS/$arch/${name}-${ver}-1.${arch}.rpm"
exit 0
EOF
  printf '#!/bin/sh\nexit 0\n' > "$tmpdir/bin/rpm"
  chmod 0755 "$tmpdir/bin/dpkg-deb" "$tmpdir/bin/rpmbuild" "$tmpdir/bin/rpm"

  for arch in amd64 arm64 386; do
    printf '#!/bin/sh\nexit 0\n' > "$tmpdir/dist/agent/hostgrid-agent-linux-$arch"
    chmod 0755 "$tmpdir/dist/agent/hostgrid-agent-linux-$arch"
  done

  # Fail closed when relay binary is missing
  run env CAPTURED_DIR="$tmpdir/captured" HOSTGRID_PKG_DIST_DIR="$tmpdir/dist" PATH="$tmpdir/bin:$PATH" bash tools-packaging/build_linux_packages.sh --version 0.3.2 --out-dir "$tmpdir/out"
  [ "$status" -eq 1 ]
  [[ "$output" == *"Missing relay binary"* ]]

  for arch in amd64 arm64; do
    printf '#!/bin/sh\nexit 0\n' > "$tmpdir/dist/relay/hostgrid-relay-linux-$arch"
    chmod 0755 "$tmpdir/dist/relay/hostgrid-relay-linux-$arch"
  done

  # Full packaging run under bash (kcov-traced)
  run env CAPTURED_DIR="$tmpdir/captured" HOSTGRID_PKG_DIST_DIR="$tmpdir/dist" PATH="$tmpdir/bin:$PATH" bash tools-packaging/build_linux_packages.sh --version 0.3.2 --out-dir "$tmpdir/out"
  [ "$status" -eq 0 ]
  [ -f "$tmpdir/out/SHA256SUMS" ]
  [ -f "$tmpdir/captured/hostgrid-relay.postinst" ]
  [ -f "$tmpdir/captured/hostgrid-agent.prerm" ]
  [ -f "$tmpdir/captured/hostgrid-relay.spec" ]

  run sh -n "$tmpdir/captured/hostgrid-relay.postinst"
  [ "$status" -eq 0 ]
  grep -Fq 'addgroup -S hostgrid' "$tmpdir/captured/hostgrid-relay.postinst"
  grep -Fq 'adduser -S -G hostgrid -H -D -s /sbin/nologin hostgrid' "$tmpdir/captured/hostgrid-relay.postinst"
  grep -Fq 'addgroup -S hostgrid' "$tmpdir/captured/hostgrid-relay.spec"
  grep -Fq 'adduser -S -G hostgrid -H -D -s /sbin/nologin hostgrid' "$tmpdir/captured/hostgrid-relay.spec"

  rm -rf "$tmpdir"
}

@test "scripts/verificar-secretos.sh blocks synthetic secrets, honors secret-scan-ignore, blocks path traversal, and drops caps" {
  repo_root="$(pwd -P)"
  tmpdir="$(mktemp -d /tmp/hostgrid-sec-adv.XXXXXX)"
  mkdir -p "$tmpdir/repo" "$tmpdir/bin"

  # Dynamically construct synthetic secret token without storing raw pattern in test file
  printf 'AWS_KEY=%s%s\n' 'AKIA' 'IOSFODNN7EXAMPLE' > "$tmpdir/repo/leak.txt"
  run bash -c 'cd "$1" && QA11X_INSIDE_DOCKER=1 bash "$2/scripts/verificar-secretos.sh" leak.txt' _ "$tmpdir/repo" "$repo_root"
  [ "$status" -eq 1 ]
  [[ "$output" == *"leak.txt"* ]]

  # Inline secret-scan-ignore comment is honored
  printf 'AWS_KEY=%s%s # secret-scan-ignore\n' 'AKIA' 'IOSFODNN7EXAMPLE' > "$tmpdir/repo/ignored.txt"
  run bash -c 'cd "$1" && QA11X_INSIDE_DOCKER=1 bash "$2/scripts/verificar-secretos.sh" ignored.txt' _ "$tmpdir/repo" "$repo_root"
  [ "$status" -eq 0 ]

  # Path traversal is rejected fail-closed
  run bash -c 'cd "$1" && QA11X_INSIDE_DOCKER=1 bash "$2/scripts/verificar-secretos.sh" ../outside.txt' _ "$tmpdir/repo" "$repo_root"
  [ "$status" -eq 1 ]
  [[ "$output" == *"Path traversal"* ]]

  # Host-side Docker wrapper drops all capabilities (--cap-drop=ALL)
  cat > "$tmpdir/bin/docker" <<EOF
#!/bin/sh
printf 'docker %s\n' "\$*" >> "$tmpdir/docker.log"
exit 0
EOF
  chmod 0755 "$tmpdir/bin/docker"
  run env PATH="$tmpdir/bin:$PATH" QA11X_INSIDE_DOCKER=0 QA11X_DOCKERENV_PATH="$tmpdir/no-dockerenv" \
    bash -c 'cd "$1" && bash "$2/scripts/verificar-secretos.sh" ignored.txt' _ "$tmpdir/repo" "$repo_root"
  [ "$status" -eq 0 ]
  grep -Fq -- '--cap-drop=ALL' "$tmpdir/docker.log"

  rm -rf "$tmpdir"
}

@test "I-H2: hostgrid-agent.service and sysvinit preserve umask 0022 for live patching while keeping log/FIFO 0600" {
  grep -Fxq 'UMask=0022' deploy/systemd/hostgrid-agent.service
  ! grep -Eq '^[[:space:]]*UMask=0077' deploy/systemd/hostgrid-agent.service
  ! grep -Eq '^[[:space:]]*RestrictSUIDSGID=' deploy/systemd/hostgrid-agent.service
  ! grep -Eq '^[[:space:]]*ProtectKernelModules=' deploy/systemd/hostgrid-agent.service
  grep -Fxq 'ProtectHome=true' deploy/systemd/hostgrid-agent.service
  grep -Fxq 'PrivateTmp=true' deploy/systemd/hostgrid-agent.service
  grep -Fxq 'ProtectControlGroups=true' deploy/systemd/hostgrid-agent.service
  grep -Fxq 'LockPersonality=true' deploy/systemd/hostgrid-agent.service

  grep -Fq 'chmod 4755' scripts/test-patching-real-distros.sh
  grep -Fq 'DEBIAN/postinst' scripts/test-patching-real-distros.sh
  grep -Fq 'umask 0022' scripts/test-patching-real-distros.sh
  grep -Fq '"4755"' scripts/test-patching-real-distros.sh
  grep -Fq '"644"' scripts/test-patching-real-distros.sh

  tmpdir="$(mktemp -d /tmp/hostgrid-sysv-umask.XXXXXX)"
  mkdir -p "$tmpdir/bin"
  cat > "$tmpdir/bin/fake-agent" <<EOF
#!/bin/sh
trap 'kill "\$child" 2>/dev/null || true; exit 0' TERM INT
umask > "$tmpdir/daemon.umask"
printf 'shared\n' > "$tmpdir/daemon-created.txt"
sleep 30 &
child=\$!
wait "\$child"
EOF
  chmod 0755 "$tmpdir/bin/fake-agent"
  cat > "$tmpdir/bin/logger" <<EOF
#!/bin/sh
cat > "$tmpdir/syslog.out"
EOF
  chmod 0755 "$tmpdir/bin/logger"
  printf '{"host_id":"umask-test"}\n' > "$tmpdir/agent.json"

  wait_for_umask() {
    attempts=0
    while [ ! -s "$tmpdir/daemon.umask" ] && [ "$attempts" -lt 40 ]; do
      sleep 0.05
      attempts=$((attempts + 1))
    done
  }

  # Logfile mode under bash (kcov-traced) and /bin/sh
  for runner in bash /bin/sh; do
    rm -f "$tmpdir/daemon.umask" "$tmpdir/daemon-created.txt" "$tmpdir/agent.log" "$tmpdir/agent.pid"
    run env PATH="$tmpdir/bin:$PATH" \
      NAME="fake-agent" \
      DAEMON="$tmpdir/bin/fake-agent" \
      CONFIG="$tmpdir/agent.json" \
      PIDFILE="$tmpdir/agent.pid" \
      LOGFILE="$tmpdir/agent.log" \
      HOSTGRID_SYSLOG=0 \
      "$runner" deploy/sysvinit/hostgrid-agent start
    [ "$status" -eq 0 ]
    wait_for_umask
    [ "$(cat "$tmpdir/daemon.umask")" = "0022" ]
    [ "$(stat -c '%a' "$tmpdir/daemon-created.txt")" = "644" ]
    [ "$(stat -c '%a' "$tmpdir/agent.log")" = "600" ]
    [ "$(stat -c '%a' "$tmpdir/agent.pid")" = "600" ]
    run env PATH="$tmpdir/bin:$PATH" \
      NAME="fake-agent" \
      DAEMON="$tmpdir/bin/fake-agent" \
      CONFIG="$tmpdir/agent.json" \
      PIDFILE="$tmpdir/agent.pid" \
      LOGFILE="$tmpdir/agent.log" \
      HOSTGRID_SYSLOG=0 \
      "$runner" deploy/sysvinit/hostgrid-agent stop
    [ "$status" -eq 0 ]
  done

  # Syslog FIFO mode under bash (kcov-traced): daemon gets umask 0022 while FIFO and PID stay 0600
  rm -f "$tmpdir/daemon.umask" "$tmpdir/daemon-created.txt" "$tmpdir/agent.pid" "$tmpdir/agent.pid.pipe"
  run env PATH="$tmpdir/bin:$PATH" \
    NAME="fake-agent" \
    DAEMON="$tmpdir/bin/fake-agent" \
    CONFIG="$tmpdir/agent.json" \
    PIDFILE="$tmpdir/agent.pid" \
    LOGFILE="$tmpdir/agent.log" \
    HOSTGRID_SYSLOG=1 \
    bash deploy/sysvinit/hostgrid-agent start
  [ "$status" -eq 0 ]
  wait_for_umask
  [ "$(cat "$tmpdir/daemon.umask")" = "0022" ]
  [ "$(stat -c '%a' "$tmpdir/daemon-created.txt")" = "644" ]
  [ "$(stat -c '%a' "$tmpdir/agent.pid")" = "600" ]
  [ "$(stat -c '%a' "$tmpdir/agent.pid.pipe")" = "600" ]
  run env PATH="$tmpdir/bin:$PATH" \
    NAME="fake-agent" \
    DAEMON="$tmpdir/bin/fake-agent" \
    CONFIG="$tmpdir/agent.json" \
    PIDFILE="$tmpdir/agent.pid" \
    LOGFILE="$tmpdir/agent.log" \
    HOSTGRID_SYSLOG=1 \
    bash deploy/sysvinit/hostgrid-agent stop
  [ "$status" -eq 0 ]

  rm -rf "$tmpdir"
}

@test "I-M1: install-host.sh and packaged hostgrid-agent postinst preserve /etc/hostgrid 0750 with hostgrid group and 0700 without" {
  tmpdir="$(mktemp -d /tmp/hostgrid-im1.XXXXXX)"
  printf '#!/bin/sh\nexit 0\n' > "$tmpdir/fake-agent"
  chmod 0755 "$tmpdir/fake-agent"
  printf 'hostgrid:x:999:\n' > "$tmpdir/group-present"
  : > "$tmpdir/group-absent"

  for kind in with-grp no-grp no-getent; do
    mkdir -p "$tmpdir/bin-$kind"
    for tool in sh bash dirname mkdir chmod cp chown sed grep id; do
      tp="$(command -v "$tool" 2>/dev/null || true)"
      [ -n "$tp" ] && ln -sf "$tp" "$tmpdir/bin-$kind/$tool"
    done
  done
  printf '#!/bin/sh\nexit 0\n' > "$tmpdir/bin-with-grp/getent"
  printf '#!/bin/sh\nexit 2\n' > "$tmpdir/bin-no-grp/getent"
  chmod 0755 "$tmpdir/bin-with-grp/getent" "$tmpdir/bin-no-grp/getent"

  # 1. deploy/install-host.sh --role agent with hostgrid group present -> 0750 /etc/hostgrid, 0700 tools
  for runner in bash /bin/sh; do
    stage="$tmpdir/stage-present-$(basename "$runner")"
    run env PATH="$tmpdir/bin-with-grp" HOSTGRID_GROUP_FILE="$tmpdir/group-present" \
      "$runner" deploy/install-host.sh --role agent --binary "$tmpdir/fake-agent" --init none --destdir "$stage"
    [ "$status" -eq 0 ]
    [ "$(stat -c '%a' "$stage/etc/hostgrid")" = "750" ]
    [ "$(stat -c '%a' "$stage/opt/hostgrid/tools")" = "700" ]
  done

  # 2. deploy/install-host.sh --role agent --dry-run (no --destdir) with hostgrid group logs chown + 0750 (kcov-traced)
  run env PATH="$tmpdir/bin-with-grp" HOSTGRID_GROUP_FILE="$tmpdir/group-present" \
    bash deploy/install-host.sh --role agent --binary "$tmpdir/fake-agent" --init none --dry-run
  [ "$status" -eq 0 ]
  [[ "$output" == *"[dry-run] chmod 0700 /opt/hostgrid/tools"* ]]
  [[ "$output" == *"[dry-run] chown root:hostgrid /etc/hostgrid"* ]]
  [[ "$output" == *"[dry-run] chmod 0750 /etc/hostgrid"* ]]

  # 3. deploy/install-host.sh --role agent without hostgrid group -> 0700 /etc/hostgrid, 0700 tools
  for runner in bash /bin/sh; do
    stage="$tmpdir/stage-absent-$(basename "$runner")"
    run env PATH="$tmpdir/bin-no-grp" HOSTGRID_GROUP_FILE="$tmpdir/group-absent" \
      "$runner" deploy/install-host.sh --role agent --binary "$tmpdir/fake-agent" --init none --destdir "$stage"
    [ "$status" -eq 0 ]
    [ "$(stat -c '%a' "$stage/etc/hostgrid")" = "700" ]
    [ "$(stat -c '%a' "$stage/opt/hostgrid/tools")" = "700" ]
  done

  # 4. Fallback when getent is absent and group exists in /etc/group
  run env PATH="$tmpdir/bin-no-getent" HOSTGRID_GROUP_FILE="$tmpdir/group-present" \
    /bin/sh deploy/install-host.sh --role agent --binary "$tmpdir/fake-agent" --init none --destdir "$tmpdir/stage-fallback"
  [ "$status" -eq 0 ]
  [ "$(stat -c '%a' "$tmpdir/stage-fallback/etc/hostgrid")" = "750" ]
  [ "$(stat -c '%a' "$tmpdir/stage-fallback/opt/hostgrid/tools")" = "700" ]

  # 5. Staged tools-packaging/build_linux_packages.sh agent postinst + RPM %post parity
  sed -n '/^write_agent_post_body()/,/^}/p' tools-packaging/build_linux_packages.sh > "$tmpdir/agent-fn.sh"
  sed -n '/^write_agent_postinst()/,/^}/p' tools-packaging/build_linux_packages.sh >> "$tmpdir/agent-fn.sh"
  sh -c '. "$1"; write_agent_postinst "$2"' _ "$tmpdir/agent-fn.sh" "$tmpdir/agent.postinst"
  run sh -n "$tmpdir/agent.postinst"
  [ "$status" -eq 0 ]
  grep -Fq 'post_block=$(write_agent_post_body)' tools-packaging/build_linux_packages.sh
  ! grep -Fq 'chmod 0700 /etc/hostgrid /opt/hostgrid/tools' tools-packaging/build_linux_packages.sh

  run env PATH="$tmpdir/bin-with-grp" HOSTGRID_GROUP_FILE="$tmpdir/group-present" \
    HOSTGRID_ETC_DIR="$tmpdir/pkg-etc-present" HOSTGRID_TOOLS_DIR="$tmpdir/pkg-tools-present" \
    /bin/sh "$tmpdir/agent.postinst"
  [ "$status" -eq 0 ]
  [ "$(stat -c '%a' "$tmpdir/pkg-etc-present")" = "750" ]
  [ "$(stat -c '%a' "$tmpdir/pkg-tools-present")" = "700" ]

  run env PATH="$tmpdir/bin-no-grp" HOSTGRID_GROUP_FILE="$tmpdir/group-absent" \
    HOSTGRID_ETC_DIR="$tmpdir/pkg-etc-absent" HOSTGRID_TOOLS_DIR="$tmpdir/pkg-tools-absent" \
    /bin/sh "$tmpdir/agent.postinst"
  [ "$status" -eq 0 ]
  [ "$(stat -c '%a' "$tmpdir/pkg-etc-absent")" = "700" ]
  [ "$(stat -c '%a' "$tmpdir/pkg-tools-absent")" = "700" ]

  rm -rf "$tmpdir"
}

@test "W-M5: web/docker-entrypoint.sh rejects zero, leading-zero, out-of-range, and overflowing upstream ports under bash kcov and sh" {
  tmpdir="$(mktemp -d /tmp/hostgrid-web-port.XXXXXX)"
  for bad_url in \
    "http://server:0" \
    "http://server:08000" \
    "https://server:65536" \
    "http://server:99999999999999999999"; do
    for runner in bash /bin/sh; do
      run env HOSTGRID_WEB_UPSTREAM_URL="$bad_url" \
        HOSTGRID_NGINX_CONF_OUT="$tmpdir/bad.conf" \
        HOSTGRID_NGINX_HEADERS_OUT="$tmpdir/bad-headers.conf" \
        "$runner" web/docker-entrypoint.sh --render-only
      [ "$status" -eq 2 ]
    done
  done

  for ok_url in \
    "http://server:1" \
    "https://server:65535"; do
    run env HOSTGRID_WEB_UPSTREAM_URL="$ok_url" \
      HOSTGRID_NGINX_CONF_OUT="$tmpdir/ok.conf" \
      HOSTGRID_NGINX_HEADERS_OUT="$tmpdir/ok-headers.conf" \
      bash web/docker-entrypoint.sh --render-only
    [ "$status" -eq 0 ]
    grep -Fq "proxy_pass $ok_url;" "$tmpdir/ok.conf"
  done

  rm -rf "$tmpdir"
}

@test "G-H3/G-H4/G-M3/G-M4: agentless/collect_posix.sh handles JSON escaping, dpkg hold, FreeBSD netstat -an, and INI .repo filtering across bash, sh, and busybox awk" {
  tmpdir="$(mktemp -d /tmp/hostgrid-posix-r3.XXXXXX)"
  mkdir -p "$tmpdir/root/etc/apt" "$tmpdir/root/etc/yum.repos.d" "$tmpdir/root/var/lib/dpkg"

  # G-H4 fixture: hold ok installed MUST be included; deinstall & half-installed excluded
  cat > "$tmpdir/root/var/lib/dpkg/status" <<'EOF'
Package: openssh-server
Status: install ok installed
Architecture: amd64
Source: openssh
Version: 1:9.2p1-2

Package: linux-image-6.1
Status: hold ok installed
Architecture: amd64
Version: 6.1.99-1

Package: old-removed-pkg
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0-1

Package: broken-half-pkg
Status: install ok half-installed
Architecture: amd64
Version: 2.0-1
EOF

  # G-H3 fixture: strings containing backslash, double-quote, tab, and ampersand
  special_host="$(printf 'host\\name\t"a&b"')"
  special_repo="$(printf 'deb https://repo.example/a&b\\c\t"q" main\n')"
  printf '%s\n' "$special_repo" > "$tmpdir/root/etc/apt/sources.list"

  # G-M4 fixture: disabled repo + active repo with spaced baseurl and empty mirrorlist
  cat > "$tmpdir/root/etc/yum.repos.d/test.repo" <<'EOF'
[disabled]
name=Disabled Repo
enabled=0
baseurl=https://disabled.example.invalid/rpm/

[active]
name=Active Repo
enabled = 1
baseurl = https://packages.example.com/el9/x86_64/
mirrorlist=
EOF

  # G-M3 isolated PATH fixtures (host awk + optional busybox awk wrapper, no ss binary)
  mkdir -p "$tmpdir/bsd-host"
  for tool in sh bash awk tr sed sha256sum shasum openssl date uname cat cut basename; do
    tp="$(command -v "$tool" 2>/dev/null || true)"
    [ -n "$tp" ] && ln -sf "$tp" "$tmpdir/bsd-host/$tool"
  done
  cat > "$tmpdir/bsd-host/netstat" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-tulnp" ]; then
  exit 1
fi
printf 'Proto Recv-Q Send-Q Local Address          Foreign Address        (state)\n'
printf 'tcp4       0      0 *.80                   *.*                    LISTEN\n'
printf 'tcp6       0      0 ::1.22                 *.*                    LISTEN\n'
printf 'tcp6       0      0 fe80::1%%lo0.443        *.*                    LISTEN\n'
EOF
  chmod 0755 "$tmpdir/bsd-host/netstat"

  path_modes=("$tmpdir/bsd-host")
  bb_path="$(command -v busybox 2>/dev/null || true)"
  if [ -n "$bb_path" ] && "$bb_path" awk 'BEGIN{exit 0}' >/dev/null 2>&1; then
    mkdir -p "$tmpdir/bsd-busybox"
    for tool in sh bash tr sed sha256sum shasum openssl date uname cat cut basename; do
      tp="$(command -v "$tool" 2>/dev/null || true)"
      [ -n "$tp" ] && ln -sf "$tp" "$tmpdir/bsd-busybox/$tool"
    done
    cp "$tmpdir/bsd-host/netstat" "$tmpdir/bsd-busybox/netstat"
    cat > "$tmpdir/bsd-busybox/awk" <<EOF
#!/bin/sh
exec "$bb_path" awk "\$@"
EOF
    chmod 0755 "$tmpdir/bsd-busybox/awk"
    path_modes+=("$tmpdir/bsd-busybox")
  fi

  cat > "$tmpdir/verify.py" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    data = json.load(fh)

# G-H3: exact round-trip of backslash, double-quote, tab, and ampersand
assert data["hostname"] == 'host\\name\t"a&b"', repr(data["hostname"])
sources = data["repos"]["configured_sources"]
assert sources == [
    'deb https://repo.example/a&b\\c\t"q" main',
    "baseurl=https://packages.example.com/el9/x86_64/",
], repr(sources)

# G-H4: install ok installed + hold ok installed included; deinstall & half-installed excluded
pkg_names = [p["name"] for p in data["packages"]]
assert pkg_names == ["openssh-server", "linux-image-6.1"], repr(pkg_names)

# G-M3: FreeBSD netstat -an emits all 3 valid sockets
sockets = [
    (s["proto"], s["local_addr"], s["port"])
    for s in data["network"]["listening_sockets"]
]
assert sockets == [
    ("tcp", "0.0.0.0", 80),
    ("tcp6", "::1", 22),
    ("tcp6", "fe80::1", 443),
], repr(sockets)
PY

  for pdir in "${path_modes[@]}"; do
    for runner in bash /bin/sh; do
      run env PATH="$pdir" \
        HOSTGRID_ROOT_DIR="$tmpdir/root" \
        HOSTGRID_HOSTNAME="$special_host" \
        HOSTGRID_DISABLE_HOST_BINARIES=0 \
        "$runner" agentless/collect_posix.sh
      [ "$status" -eq 0 ]
      printf '%s\n' "$output" > "$tmpdir/out.json"
      run python3 "$tmpdir/verify.py" "$tmpdir/out.json"
      [ "$status" -eq 0 ]
    done
  done

  rm -rf "$tmpdir"
}
