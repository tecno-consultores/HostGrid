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

@test "orphan template files are absent, root .dockerignore exists, and GPL-3.0-only v0.2.0 is unified" {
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
  grep -Fq 'version = "0.2.0"' server/pyproject.toml
  grep -Fq '"version": "0.2.0"' web/package.json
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
  run sh tools-packaging/build_sbom.sh --help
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
  run sh tools-packaging/build_linux_packages.sh --help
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
  grep -Fq 'proxy_send_timeout 120s;' "$conf_http"
  grep -Fq 'proxy_read_timeout 120s;' "$conf_http"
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
