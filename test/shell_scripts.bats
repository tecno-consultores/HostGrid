# SPDX-License-Identifier: GPL-3.0-only
# BATS test suite for HostGrid POSIX shell scripts (QA-11X L03 Bash).

@test "all HostGrid POSIX shell scripts pass sh -n syntax check" {
  scripts=(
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
  for s in "${scripts[@]}"; do
    run sh -n "$s"
    [ "$status" -eq 0 ]
  done
}

@test "agentless/collect_posix.sh emits valid agentless JSON payload" {
  run sh agentless/collect_posix.sh
  [ "$status" -eq 0 ]
  [[ "$output" == *'"connectivity_mode":"agentless"'* ]] || [[ "$output" == *'"connectivity_mode": "agentless"'* ]]
  [[ "$output" == *'"probe"'* ]]
  [[ "$output" == *'"packages"'* ]]
}

@test "scripts/backup-postgres.sh prints usage on --help and rejects invalid identifiers" {
  run sh scripts/backup-postgres.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage: backup-postgres.sh"* ]]

  run sh scripts/backup-postgres.sh --user "bad;user"
  [ "$status" -eq 2 ]
}

@test "scripts/restore-postgres.sh prints usage on --help and rejects missing --file" {
  run sh scripts/restore-postgres.sh --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage: restore-postgres.sh"* ]]

  run sh scripts/restore-postgres.sh
  [ "$status" -ne 0 ]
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
