.DEFAULT_GOAL := help

VERSION ?= 0.3.2
GO_IMAGE ?= golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa
GOLANGCI_IMAGE ?= golangci/golangci-lint@sha256:2ba875b990f1d8501ad4ec19be1ea0701e316ec3a4b764f7b129f62f01318bbf
PY_IMAGE ?= python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
NODE_IMAGE ?= node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
PG_IMAGE ?= postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73
SHELLCHECK_IMAGE ?= koalaman/shellcheck-alpine:v0.10.0@sha256:5921d946dac740cbeec2fb1c898747b6105e585130cc7f0602eec9a10f7ddb63
TRIVY_IMAGE ?= aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb

COMPOSE_FILE := $(CURDIR)/deploy/docker-compose.yml
SYSLOG_COMPOSE_FILE := $(CURDIR)/deploy/docker-compose.syslog.yml
INTEGRATION_COMPOSE_FILE := $(CURDIR)/deploy/docker-compose.integration.yml
ENV_FILE := $(CURDIR)/deploy/.env
AGENT_DIR := $(CURDIR)/agent
RELAY_DIR := $(CURDIR)/relay
SERVER_DIR := $(CURDIR)/server
WEB_DIR := $(CURDIR)/web
DIST_AGENT_DIR := $(CURDIR)/dist/agent
DIST_RELAY_DIR := $(CURDIR)/dist/relay
LYNIS_OUT_DIR ?= $(CURDIR)/tools-packaging/out

QA_COMPOSE_FILE := $(CURDIR)/docker-compose.qa.yml
BASH_QA_IMAGE ?= sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d
PY_UV_IMAGE ?= sinfallas/base-python-uv:3.15@sha256:74c174a5e7f7eaa76a37f76e299ef0262e072e2c892b15fd4b4273c6f7a6175d

DOCKER_USER := -u $$(id -u):$$(id -g)
DOCKER_HARDEN := --rm --restart=no --init --cap-drop=ALL --cpus=2 --memory=2g --pids-limit=256 --security-opt=no-new-privileges:true

.PHONY: help build-agent lint-agent test-agent \
        build-relay lint-relay test-relay \
        lint-server test-server lint-shell test-bats \
        lint-web test-web build-web \
        package-linux sbom publish-images \
        test test-pg test-e2e-stack test-patching-real scan-trivy \
        backup-pg restore-pg \
        generate-pki bundle-lynis validate-compose \
        qa-lint qa-unit qa-parity qa-orphans qa-contracts \
        qa-bdd qa-e2e-browser qa-mutation qa-dast qa-perf qa-perf-fleet qa-chaos \
        qa-calm qa-ast qa-all certify clean-cache qa-clean \
        up down logs clean

help: ## Muestra los comandos disponibles de HostGrid
	@printf "HostGrid v%s — Comandos disponibles:\n\n" "$(VERSION)"
	@grep -E '^[a-zA-Z0-9_-]+:.*##' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

build-agent: ## Compila hostgrid-agent estático (CGO_ENABLED=0) para amd64, arm64 y 386
	@mkdir -p "$(DIST_AGENT_DIR)"
	docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
		-e HOME=/tmp \
		-e GOCACHE=/tmp/go-build \
		-e GOMODCACHE=/tmp/go-mod \
		-e CGO_ENABLED=0 \
		-v "$(CURDIR):/workspace" \
		-w /workspace/agent \
		"$(GO_IMAGE)" sh -c '\
			set -eu; \
			for arch in amd64 arm64 386; do \
				GOOS=linux GOARCH="$$arch" go build -mod=readonly -trimpath \
					-ldflags="-s -w -X main.version=$(VERSION)" \
					-o "/workspace/dist/agent/hostgrid-agent-linux-$${arch}" \
					./cmd/hostgrid-agent; \
			done; \
			cd /workspace/dist/agent && sha256sum hostgrid-agent-linux-* > SHA256SUMS'

lint-agent: ## Ejecuta gofmt, go vet y golangci-lint (CC <= 5) sobre el agente Go 1.27
	docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
		-e HOME=/tmp \
		-e GOCACHE=/tmp/go-build \
		-e GOMODCACHE=/tmp/go-mod \
		-v "$(AGENT_DIR):/src:ro" \
		-w /src \
		"$(GO_IMAGE)" sh -c '\
			set -eu; \
			unformatted=$$(gofmt -l .); \
			if [ -n "$$unformatted" ]; then echo "Archivos sin gofmt:"; echo "$$unformatted"; exit 1; fi; \
			go vet ./...'
	docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
		-e HOME=/tmp \
		-e GOCACHE=/tmp/go-build \
		-e GOMODCACHE=/tmp/go-mod \
		-e GOLANGCI_LINT_CACHE=/tmp/golangci-cache \
		-v "$(CURDIR):/workspace:ro" \
		-w /workspace/agent \
		"$(GOLANGCI_IMAGE)" golangci-lint run --config /workspace/.golangci.yml ./...

test-agent: ## Ejecuta pruebas unitarias y cobertura del agente Go en contenedor efímero
	@mkdir -p "$(CURDIR)/.agents/.cache/coverage"
	@rm -f "$(CURDIR)/.agents/.cache/coverage/agent.out"
	docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
		-e HOME=/tmp \
		-e GOCACHE=/tmp/go-build \
		-e GOMODCACHE=/tmp/go-mod \
		-e CGO_ENABLED=0 \
		-v "$(AGENT_DIR):/src:ro" \
		-v "$(CURDIR)/.agents/.cache/coverage:/coverage" \
		-w /src \
		"$(GO_IMAGE)" go test -v -coverprofile=/coverage/agent.out ./...

build-relay: ## Compila hostgrid-relay estático (CGO_ENABLED=0) para amd64 y arm64
	@mkdir -p "$(DIST_RELAY_DIR)"
	docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
		-e HOME=/tmp \
		-e GOCACHE=/tmp/go-build \
		-e GOMODCACHE=/tmp/go-mod \
		-e CGO_ENABLED=0 \
		-v "$(CURDIR):/workspace" \
		-w /workspace/relay \
		"$(GO_IMAGE)" sh -c '\
			set -eu; \
			for arch in amd64 arm64; do \
				GOOS=linux GOARCH="$$arch" go build -mod=readonly -trimpath \
					-ldflags="-s -w -X main.version=$(VERSION)" \
					-o "/workspace/dist/relay/hostgrid-relay-linux-$${arch}" \
					./cmd/hostgrid-relay; \
			done; \
			cd /workspace/dist/relay && sha256sum hostgrid-relay-linux-* > SHA256SUMS'

lint-relay: ## Ejecuta gofmt, go vet y golangci-lint (CC <= 5) sobre el nodo Relay DMZ Go 1.27
	docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
		-e HOME=/tmp \
		-e GOCACHE=/tmp/go-build \
		-e GOMODCACHE=/tmp/go-mod \
		-v "$(RELAY_DIR):/src:ro" \
		-w /src \
		"$(GO_IMAGE)" sh -c '\
			set -eu; \
			unformatted=$$(gofmt -l .); \
			if [ -n "$$unformatted" ]; then echo "Archivos sin gofmt:"; echo "$$unformatted"; exit 1; fi; \
			go vet ./...'
	docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
		-e HOME=/tmp \
		-e GOCACHE=/tmp/go-build \
		-e GOMODCACHE=/tmp/go-mod \
		-e GOLANGCI_LINT_CACHE=/tmp/golangci-cache \
		-v "$(CURDIR):/workspace:ro" \
		-w /workspace/relay \
		"$(GOLANGCI_IMAGE)" golangci-lint run --config /workspace/.golangci.yml ./...

test-relay: ## Ejecuta pruebas unitarias y cobertura del nodo Relay DMZ en contenedor efímero
	@mkdir -p "$(CURDIR)/.agents/.cache/coverage"
	@rm -f "$(CURDIR)/.agents/.cache/coverage/relay.out"
	docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
		-e HOME=/tmp \
		-e GOCACHE=/tmp/go-build \
		-e GOMODCACHE=/tmp/go-mod \
		-e CGO_ENABLED=0 \
		-v "$(RELAY_DIR):/src:ro" \
		-v "$(CURDIR)/.agents/.cache/coverage:/coverage" \
		-w /src \
		"$(GO_IMAGE)" go test -v -coverprofile=/coverage/relay.out ./...

lint-server: ## Ejecuta ruff y mypy --strict sobre el backend Python
	docker run $(DOCKER_HARDEN) $(DOCKER_USER) \
		-e HOME=/tmp \
		-e UV_CACHE_DIR=/tmp/uv-cache \
		-e UV_PROJECT_ENVIRONMENT=/tmp/qa-venv \
		-e RUFF_CACHE_DIR=/tmp/ruff-cache \
		-e PYTHONDONTWRITEBYTECODE=1 \
		-v "$(SERVER_DIR):/src:ro" \
		-w /src \
		"$(PY_UV_IMAGE)" bash -c '\
			set -eu; \
			mkdir -p /tmp/srv_work && cp /src/pyproject.toml /src/uv.lock /tmp/srv_work/ && cp -r /src/app /tmp/srv_work/; \
			cd /tmp/srv_work && uv sync --frozen --all-extras --no-install-project -q; \
			PYTHONPATH=/src /tmp/qa-venv/bin/ruff check --cache-dir=/tmp/ruff-cache /src/app /src/tests /src/mutmut_gates.py; \
			PYTHONPATH=/src /tmp/qa-venv/bin/mypy --strict --cache-dir=/tmp/mypy /src/app /src/tests /src/mutmut_gates.py'

test-server: ## Ejecuta pytest con cobertura >=95% en contenedor Python efímero
	@mkdir -p "$(CURDIR)/.agents/.cache/coverage"
	docker run $(DOCKER_HARDEN) $(DOCKER_USER) \
		-e HOME=/tmp \
		-e UV_CACHE_DIR=/tmp/uv-cache \
		-e UV_PROJECT_ENVIRONMENT=/tmp/qa-venv \
		-e COVERAGE_FILE=/tmp/.coverage \
		-e PYTHONDONTWRITEBYTECODE=1 \
		-v "$(SERVER_DIR):/app/server:ro" \
		-v "$(CURDIR)/agentless:/agentless:ro" \
		-v "$(CURDIR)/.agents/.cache/coverage:/coverage" \
		-w /app/server \
		"$(PY_UV_IMAGE)" bash -c '\
			set -eu; \
			mkdir -p /tmp/srv_work && cp /app/server/pyproject.toml /app/server/uv.lock /tmp/srv_work/ && cp -r /app/server/app /tmp/srv_work/; \
			cd /tmp/srv_work && uv sync --frozen --all-extras --no-install-project -q; \
			cd /app/server && PYTHONPATH=/app/server /tmp/qa-venv/bin/pytest -o cache_dir=/tmp/pytest-cache --cov-report=xml:/coverage/server-coverage.xml'

lint-shell: ## Valida scripts POSIX (-s sh) y Bash (-s bash) con shellcheck
	@posix_scripts=""; \
	for f in \
		"$(CURDIR)/agentless/collect_posix.sh" \
		"$(CURDIR)/tools-packaging/build_lynis_bundle.sh" \
		"$(CURDIR)/tools-packaging/build_linux_packages.sh" \
		"$(CURDIR)/tools-packaging/build_sbom.sh" \
		"$(CURDIR)/server/docker-entrypoint.sh" \
		"$(CURDIR)/web/docker-entrypoint.sh" \
		"$(CURDIR)/deploy/generate-pki.sh" \
		"$(CURDIR)/deploy/install-host.sh" \
		"$(CURDIR)/deploy/sysvinit/hostgrid-agent" \
		"$(CURDIR)/scripts/make-in-docker.sh" \
		"$(CURDIR)/scripts/test-postgres.sh" \
		"$(CURDIR)/scripts/backup-postgres.sh" \
		"$(CURDIR)/scripts/restore-postgres.sh" \
		"$(CURDIR)/scripts/integration-e2e.sh" \
		"$(CURDIR)/scripts/test-patching-real-distros.sh"; do \
		if [ -f "$$f" ]; then posix_scripts="$$posix_scripts /workspace/$${f#$(CURDIR)/}"; fi; \
	done; \
	bash_scripts=""; \
	for f in \
		"$(CURDIR)/scripts/build.sh" \
		"$(CURDIR)/scripts/limpieza.sh" \
		"$(CURDIR)/scripts/auditar-infra.sh" \
		"$(CURDIR)/scripts/verificar-secretos.sh" \
		"$(CURDIR)/scripts/actualizar-grafos-graphify.sh" \
		"$(CURDIR)/.agents/scripts/certify_task_completion.sh" \
		"$(CURDIR)/.agents/scripts/validate_calm_architecture.sh"; do \
		if [ -f "$$f" ]; then bash_scripts="$$bash_scripts /workspace/$${f#$(CURDIR)/}"; fi; \
	done; \
	if [ -n "$$posix_scripts" ]; then \
		docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
			-v "$(CURDIR):/workspace:ro" \
			"$(SHELLCHECK_IMAGE)" shellcheck -s sh $$posix_scripts; \
	fi; \
	if [ -n "$$bash_scripts" ]; then \
		docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
			-v "$(CURDIR):/workspace:ro" \
			"$(SHELLCHECK_IMAGE)" shellcheck -s bash $$bash_scripts; \
	fi

lint-web: ## Ejecuta typecheck y eslint del frontend en contenedor Node efímero
	docker run $(DOCKER_HARDEN) $(DOCKER_USER) \
		-e HOME=/tmp \
		-e npm_config_cache=/tmp/npm-cache \
		-v "$(WEB_DIR):/src:ro" \
		"$(NODE_IMAGE)" sh -c 'set -eu; cp -r /src /tmp/web; rm -rf /tmp/web/node_modules /tmp/web/dist /tmp/web/coverage; cd /tmp/web && npm ci --ignore-scripts --no-audit --no-fund && npm run typecheck && npm run lint'

test-web: ## Ejecuta pruebas unitarias y cobertura del frontend con Vitest en contenedor Node efímero
	@mkdir -p "$(CURDIR)/.agents/.cache/coverage"
	docker run $(DOCKER_HARDEN) $(DOCKER_USER) \
		-e HOME=/tmp \
		-e npm_config_cache=/tmp/npm-cache \
		-v "$(WEB_DIR):/src:ro" \
		-v "$(CURDIR)/.agents/.cache/coverage:/coverage" \
		"$(NODE_IMAGE)" sh -c 'set -eu; cp -r /src /tmp/web; rm -rf /tmp/web/node_modules /tmp/web/dist /tmp/web/coverage; cd /tmp/web && npm ci --ignore-scripts --no-audit --no-fund && npm run test:coverage && if [ -f /tmp/web/coverage/lcov.info ]; then sed "s|^SF:src/|SF:web/src/|" /tmp/web/coverage/lcov.info > /coverage/web-lcov.info; fi'

test-bats: ## Ejecuta pruebas BATS para scripts shell con cobertura kcov en contenedor rootless sin red
	@mkdir -p "$(CURDIR)/.agents/.cache/coverage"
	docker run $(DOCKER_HARDEN) --network none --cap-drop=ALL $(DOCKER_USER) \
		-e HOME=/tmp \
		-e _USER=qa \
		-v "$(CURDIR):/app:ro" \
		-v "$(CURDIR)/.agents/.cache/coverage:/coverage" \
		-w /app \
		"$(BASH_QA_IMAGE)" bash -c 'set -euo pipefail; kcov --bash-method=PS4 --include-path=/app/scripts,/app/agentless,/app/deploy,/app/tools-packaging,/app/server,/app/web /tmp/kcov-out bats test/shell_scripts.bats; xml_file=$$(find /tmp/kcov-out -name cobertura.xml | head -n 1); if [ -n "$$xml_file" ]; then grep -v "^<!DOCTYPE " "$$xml_file" > /coverage/bash-cobertura.xml; fi'

build-web: ## Compila bundle de producción del frontend en contenedor Node efímero
	@mkdir -p "$(WEB_DIR)/dist"
	docker run $(DOCKER_HARDEN) $(DOCKER_USER) \
		-e HOME=/tmp \
		-e npm_config_cache=/tmp/npm-cache \
		-v "$(WEB_DIR):/src:ro" \
		-v "$(WEB_DIR)/dist:/out" \
		"$(NODE_IMAGE)" sh -c 'set -eu; cp -r /src /tmp/web; rm -rf /tmp/web/node_modules /tmp/web/dist /tmp/web/coverage; cd /tmp/web && npm ci --ignore-scripts --no-audit --no-fund && npm run build && rm -rf /out/* && cp -r /tmp/web/dist/. /out/'

package-linux: build-agent build-relay ## Empaqueta binarios estáticos como .deb y .rpm en contenedor Docker
	docker build -q -t hostgrid-packager:local - < "$(CURDIR)/deploy/Dockerfile.packager"
	docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
		-e HOME=/tmp \
		-v "$(CURDIR):$(CURDIR)" \
		-w "$(CURDIR)" \
		hostgrid-packager:local sh "$(CURDIR)/tools-packaging/build_linux_packages.sh" --version "$(VERSION)"

sbom: ## Genera SBOM CycloneDX 1.5 JSON (y firma Ed25519 si SBOM_PRIVKEY está definida) en dist/sbom/
	@mkdir -p "$(CURDIR)/dist/sbom"
	@if [ -n "$(SBOM_PRIVKEY)" ]; then \
		docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
			-e HOME=/tmp \
			-v "$(CURDIR):$(CURDIR)" \
			-v "$(SBOM_PRIVKEY):/tmp/sbom-priv.key:ro" \
			-w "$(CURDIR)" \
			"$(PY_IMAGE)" sh "$(CURDIR)/tools-packaging/build_sbom.sh" \
				--version "$(VERSION)" \
				--out-dir "$(CURDIR)/dist/sbom" \
				--privkey /tmp/sbom-priv.key; \
	else \
		docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
			-e HOME=/tmp \
			-v "$(CURDIR):$(CURDIR)" \
			-w "$(CURDIR)" \
			"$(PY_IMAGE)" sh "$(CURDIR)/tools-packaging/build_sbom.sh" \
				--version "$(VERSION)" \
				--out-dir "$(CURDIR)/dist/sbom"; \
	fi

test: test-server test-agent test-relay test-web ## Ejecuta todas las suites de pruebas (server, agent, relay, web)

test-pg: ## Ejecuta pruebas reales de integración contra PostgreSQL 17 efímero
	PG_IMAGE="$(PG_IMAGE)" PY_UV_IMAGE="$(PY_UV_IMAGE)" "$(CURDIR)/scripts/test-postgres.sh"

backup-pg: ## Respalda PostgreSQL 17 en formato custom + SHA-256 (BACKUP_ARGS="...")
	PG_IMAGE="$(PG_IMAGE)" "$(CURDIR)/scripts/backup-postgres.sh" $(BACKUP_ARGS)

restore-pg: ## Restaura respaldo PostgreSQL 17 validando SHA-256 y WORM (RESTORE_ARGS="--file ...")
	PG_IMAGE="$(PG_IMAGE)" "$(CURDIR)/scripts/restore-postgres.sh" $(RESTORE_ARGS)

test-e2e-stack: ## Ejecuta E2E full-stack Docker TLS 1.3 + mTLS (PG17 + Server + Web + Relay + Agent)
	PY_IMAGE="$(PY_IMAGE)" "$(CURDIR)/scripts/integration-e2e.sh"

test-patching-real: ## Ejecuta parcheo y rollback real apt-get/dpkg sin wrappers sintéticos en Debian efímero
	PY_IMAGE="$(PY_IMAGE)" GO_IMAGE="$(GO_IMAGE)" "$(CURDIR)/scripts/test-patching-real-distros.sh"

scan-trivy: ## Escanea Dockerfiles, Compose y dependencias con Trivy (0 HIGH/CRITICAL)
	@mkdir -p "$(CURDIR)/.agents/.cache/trivy-db"
	docker run $(DOCKER_HARDEN) $(DOCKER_USER) \
		-e HOME=/tmp \
		-e TRIVY_CACHE_DIR=/tmp/trivy-cache \
		-v "$(CURDIR):/workspace:ro" \
		-v "$(CURDIR)/.agents/.cache/trivy-db:/tmp/trivy-cache" \
		-w /workspace \
		"$(TRIVY_IMAGE)" config --config /workspace/.trivy.yaml --timeout 10m --severity HIGH,CRITICAL --exit-code 1 .
	docker run $(DOCKER_HARDEN) $(DOCKER_USER) \
		-e HOME=/tmp \
		-e TRIVY_CACHE_DIR=/tmp/trivy-cache \
		-v "$(CURDIR):/workspace:ro" \
		-v "$(CURDIR)/.agents/.cache/trivy-db:/tmp/trivy-cache" \
		-w /workspace \
		"$(TRIVY_IMAGE)" fs --config /workspace/.trivy.yaml --scanners vuln,secret --db-repository public.ecr.aws/aquasecurity/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2,mirror.gcr.io/aquasec/trivy-db:2 --timeout 10m --severity HIGH,CRITICAL --exit-code 1 .

generate-pki: ## Genera PKI TLS 1.3/mTLS y par Ed25519 en deploy/certs/ en contenedor Docker (admite PKI_ARGS="...")
	docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
		-e HOME=/tmp \
		-v "$(CURDIR):$(CURDIR)" \
		-w "$(CURDIR)" \
		"$(PY_IMAGE)" sh "$(CURDIR)/deploy/generate-pki.sh" $(PKI_ARGS)

bundle-lynis: ## Empaqueta y firma Lynis portable en contenedor Docker (requiere LYNIS_SOURCE_DIR y LYNIS_VERSION)
	@test -n "$(LYNIS_SOURCE_DIR)" && test -n "$(LYNIS_VERSION)" || { \
		echo "Uso: make bundle-lynis LYNIS_SOURCE_DIR=/ruta/lynis LYNIS_VERSION=3.1.4 [LYNIS_PRIVKEY=/ruta/key.pem]"; \
		exit 2; \
	}
	@mkdir -p "$(LYNIS_OUT_DIR)"
	@if [ -n "$(LYNIS_PRIVKEY)" ]; then \
		docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
			-e HOME=/tmp \
			-v "$(CURDIR):$(CURDIR)" \
			-v "$(LYNIS_SOURCE_DIR):/lynis-src:ro" \
			-v "$(LYNIS_OUT_DIR):/lynis-out" \
			-v "$(LYNIS_PRIVKEY):/lynis-priv.key:ro" \
			-w "$(CURDIR)" \
			"$(PY_IMAGE)" sh "$(CURDIR)/tools-packaging/build_lynis_bundle.sh" \
				--source-dir /lynis-src \
				--version "$(LYNIS_VERSION)" \
				--out-dir /lynis-out \
				--privkey /lynis-priv.key; \
	else \
		docker run $(DOCKER_HARDEN) --network none $(DOCKER_USER) \
			-e HOME=/tmp \
			-v "$(CURDIR):$(CURDIR)" \
			-v "$(LYNIS_SOURCE_DIR):/lynis-src:ro" \
			-v "$(LYNIS_OUT_DIR):/lynis-out" \
			-w "$(CURDIR)" \
			"$(PY_IMAGE)" sh "$(CURDIR)/tools-packaging/build_lynis_bundle.sh" \
				--source-dir /lynis-src \
				--version "$(LYNIS_VERSION)" \
				--out-dir /lynis-out \
				--generate-key; \
	fi

validate-compose: ## Valida sintaxis de docker-compose.yml, overlay syslog, integration y qa
	POSTGRES_PASSWORD=ephemeral_compose_validation_only \
	HOSTGRID_APP_DB_PASSWORD=ephemeral_app_db_validation_only \
	HOSTGRID_AUDIT_HMAC_KEY=ephemeral_audit_hmac_validation_key_0123456789 \
	HOSTGRID_JWT_SECRET=ephemeral_compose_validation_secret_only \
	docker compose --profile relay --profile worker -f "$(COMPOSE_FILE)" config --quiet
	POSTGRES_PASSWORD=ephemeral_compose_validation_only \
	HOSTGRID_APP_DB_PASSWORD=ephemeral_app_db_validation_only \
	HOSTGRID_AUDIT_HMAC_KEY=ephemeral_audit_hmac_validation_key_0123456789 \
	HOSTGRID_JWT_SECRET=ephemeral_compose_validation_secret_only \
	HOSTGRID_SYSLOG_ADDRESS=udp://127.0.0.1:514 \
	docker compose --profile relay --profile worker -f "$(COMPOSE_FILE)" -f "$(SYSLOG_COMPOSE_FILE)" config --quiet
	HOSTGRID_E2E_PG_PASSWORD=ephemeral_e2e_validation_only \
	HOSTGRID_E2E_APP_DB_PASSWORD=ephemeral_e2e_app_db_validation_only \
	HOSTGRID_E2E_JWT_SECRET=ephemeral_e2e_validation_secret_only \
	HOSTGRID_E2E_AUDIT_HMAC_KEY=ephemeral_e2e_audit_hmac_validation_key_0123 \
	HOSTGRID_E2E_VAULT_KEYRING_JSON='{"k1":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}' \
	HOSTGRID_E2E_ADMIN_PASSWORD=ephemeral_e2e_admin_only \
	HOSTGRID_E2E_ED25519_PUB_B64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
	HOSTGRID_E2E_ED25519_PRIV_B64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
	HOSTGRID_E2E_PKI_DIR=/tmp/ephemeral-pki \
	docker compose -f "$(INTEGRATION_COMPOSE_FILE)" config --quiet
	HOSTGRID_E2E_PG_PASSWORD=ephemeral_e2e_validation_only \
	HOSTGRID_E2E_APP_DB_PASSWORD=ephemeral_e2e_app_db_validation_only \
	HOSTGRID_E2E_JWT_SECRET=ephemeral_e2e_validation_secret_only \
	HOSTGRID_E2E_AUDIT_HMAC_KEY=ephemeral_e2e_audit_hmac_validation_key_0123 \
	HOSTGRID_E2E_VAULT_KEYRING_JSON='{"k1":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}' \
	HOSTGRID_E2E_ADMIN_PASSWORD=ephemeral_e2e_admin_only \
	HOSTGRID_E2E_ED25519_PUB_B64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
	HOSTGRID_E2E_ED25519_PRIV_B64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
	HOSTGRID_E2E_PKI_DIR=/tmp/ephemeral-pki \
	HOSTGRID_SYSLOG_ADDRESS=udp://127.0.0.1:514 \
	docker compose -f "$(INTEGRATION_COMPOSE_FILE)" -f "$(SYSLOG_COMPOSE_FILE)" config --quiet
	HOSTGRID_E2E_PG_PASSWORD=ephemeral_e2e_validation_only \
	HOSTGRID_E2E_APP_DB_PASSWORD=ephemeral_e2e_app_db_validation_only \
	HOSTGRID_E2E_JWT_SECRET=ephemeral_e2e_validation_secret_only \
	HOSTGRID_E2E_AUDIT_HMAC_KEY=ephemeral_e2e_audit_hmac_validation_key_0123 \
	HOSTGRID_E2E_VAULT_KEYRING_JSON='{"k1":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}' \
	HOSTGRID_E2E_ADMIN_PASSWORD=ephemeral_e2e_admin_only \
	HOSTGRID_E2E_ED25519_PUB_B64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
	HOSTGRID_E2E_ED25519_PRIV_B64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
	HOSTGRID_E2E_PKI_DIR=/tmp/ephemeral-pki \
	HOSTGRID_SYSLOG_ADDRESS=udp://127.0.0.1:514 \
	docker compose --profile worker -f "$(INTEGRATION_COMPOSE_FILE)" -f "$(SYSLOG_COMPOSE_FILE)" config --quiet
	docker compose -f "$(QA_COMPOSE_FILE)" config --quiet
	@echo "docker-compose.yml, docker-compose.syslog.yml, docker-compose.integration.yml y docker-compose.qa.yml válidos."

publish-images: ## Compila multi-arch (amd64, arm64), escanea con Trivy y publica en Docker Hub
	@"$(CURDIR)/scripts/build.sh" "$(VERSION)" --push

qa-lint: lint-agent lint-relay lint-server lint-web lint-shell validate-compose ## Compuerta QA-11X L01-L02 (linters, tipado estricto, secretos e IaC)
	@"$(CURDIR)/scripts/verificar-secretos.sh"
	@"$(CURDIR)/scripts/auditar-infra.sh" --static-only
	docker run $(DOCKER_HARDEN) --network none --cap-drop=ALL $(DOCKER_USER) \
		-e HOME=/tmp \
		-e PYTHONDONTWRITEBYTECODE=1 \
		-v "$(CURDIR):/app:ro" \
		-w /app \
		"$(PY_UV_IMAGE)" python3 .agents/scripts/lint_workflows.py --workspace /app

qa-unit: test-server test-agent test-relay test-web test-bats ## Compuerta QA-11X L03 (pruebas unitarias, cobertura y BATS)

qa-parity: test-pg ## Compuerta QA-11X L04 (paridad ORM/Alembic contra PostgreSQL 17 real)

qa-orphans: ## Compuerta QA-11X L05 (verificación topológica y cero vistas UI huérfanas)
	docker run $(DOCKER_HARDEN) --network none --cap-drop=ALL $(DOCKER_USER) \
		-e HOME=/tmp \
		-e PYTHONDONTWRITEBYTECODE=1 \
		-v "$(CURDIR):/app:ro" \
		-w /app \
		"$(PY_UV_IMAGE)" bash -c 'python3 .agents/scripts/verify_topological_health.py --metrics && python3 .agents/scripts/verify_zero_orphan_vue_components.py'

qa-contracts: qa-orphans ## Compuerta QA-11X L05 (paridad API <-> UI, ORM <-> Alembic, PG17 migrations y specs)
	@mkdir -p "$(CURDIR)/.agents/.cache"
	docker run $(DOCKER_HARDEN) --network none --cap-drop=ALL $(DOCKER_USER) \
		-e HOME=/tmp \
		-e PYTHONDONTWRITEBYTECODE=1 \
		-v "$(CURDIR):/app:ro" \
		-v "$(CURDIR)/.agents/.cache:/app/.agents/.cache" \
		-w /app \
		"$(PY_UV_IMAGE)" bash -c 'set -euo pipefail; python3 .agents/scripts/verify_alembic_orm_parity.py && python3 .agents/scripts/verify_no_orphan_api_endpoints.py && python3 .agents/scripts/verify_pg_migration_safety.py --workspace /app --exit-skipped-code 0 && python3 .agents/scripts/verify_spec_conformance.py --workspace /app --exit-skipped-code 0'

qa-bdd: ## Compuerta QA-11X L06 (Karate Labs BDD API + Web contra Control Plane efímero)
	@trap 'docker compose -f "$(QA_COMPOSE_FILE)" --profile bdd down -v --remove-orphans' EXIT INT TERM; \
	QA_UID=$$(id -u) QA_GID=$$(id -g) docker compose -f "$(QA_COMPOSE_FILE)" --profile bdd build web && \
	QA_UID=$$(id -u) QA_GID=$$(id -g) docker compose -f "$(QA_COMPOSE_FILE)" --profile bdd up -d --wait --wait-timeout 120 api web && \
	QA_UID=$$(id -u) QA_GID=$$(id -g) docker compose -f "$(QA_COMPOSE_FILE)" --profile bdd run --rm -T karatelabs

qa-e2e-browser: ## Compuerta QA-11X L07 (Playwright Chromium real + @axe-core/playwright WCAG 2.2 AA)
	@trap 'rc=$$?; if [ "$$rc" -ne 0 ]; then docker compose -f "$(QA_COMPOSE_FILE)" --profile e2e logs --tail=80 || true; fi; docker compose -f "$(QA_COMPOSE_FILE)" --profile e2e down -v --remove-orphans; exit "$$rc"' EXIT INT TERM; \
	QA_UID=$$(id -u) QA_GID=$$(id -g) docker compose -f "$(QA_COMPOSE_FILE)" --profile e2e build web && \
	QA_UID=$$(id -u) QA_GID=$$(id -g) HOSTGRID_AUTH_RATE_LIMIT_PER_MIN=60 HOSTGRID_NGINX_AUTH_RATE_PER_MIN=60 HOSTGRID_NGINX_AUTH_BURST=30 docker compose -f "$(QA_COMPOSE_FILE)" --profile e2e up -d --wait --wait-timeout 120 web && \
	QA_UID=$$(id -u) QA_GID=$$(id -g) docker compose -f "$(QA_COMPOSE_FILE)" --profile e2e run --rm -T --no-deps playwright

qa-mutation: ## Compuerta QA-11X L08 (mutación real Mutmut en server/ + Stryker en web/ con MSI >= 80%)
	docker run $(DOCKER_HARDEN) $(DOCKER_USER) \
		-e HOME=/tmp \
		-e UV_CACHE_DIR=/tmp/uv-cache \
		-e UV_PROJECT_ENVIRONMENT=/tmp/qa-venv \
		-e PYTHONDONTWRITEBYTECODE=1 \
		-v "$(SERVER_DIR):/src:ro" \
		"$(PY_UV_IMAGE)" bash -c '\
			set -eu; \
			mkdir -p /tmp/mut_work && cp -r /src/pyproject.toml /src/uv.lock /src/mutmut_gates.py /src/app /src/tests /tmp/mut_work/; \
			cd /tmp/mut_work && uv sync --frozen --all-extras --no-install-project -q; \
			MUTMUT_BIN=/tmp/qa-venv/bin/mutmut /tmp/qa-venv/bin/python /tmp/mut_work/mutmut_gates.py'
	docker run $(DOCKER_HARDEN) $(DOCKER_USER) \
		-e HOME=/tmp \
		-e npm_config_cache=/tmp/npm-cache \
		-v "$(WEB_DIR):/src:ro" \
		"$(NODE_IMAGE)" sh -c 'set -eu; cp -r /src /tmp/web; rm -rf /tmp/web/node_modules /tmp/web/dist /tmp/web/coverage; cd /tmp/web && npm ci --ignore-scripts --no-audit --no-fund && npx stryker run stryker.conf.json'

qa-dast: ## Compuerta QA-11X L11 (OWASP ZAP OpenAPI + baseline contra Control Plane efímero)
	@mkdir -p "$(CURDIR)/reports"
	@trap 'docker compose -f "$(QA_COMPOSE_FILE)" --profile dast down -v --remove-orphans' EXIT INT TERM; \
	QA_UID=$$(id -u) QA_GID=$$(id -g) docker compose -f "$(QA_COMPOSE_FILE)" --profile dast up -d --wait --wait-timeout 90 api && \
	QA_UID=$$(id -u) QA_GID=$$(id -g) docker compose -f "$(QA_COMPOSE_FILE)" --profile dast run --rm -T zap && \
	docker run $(DOCKER_HARDEN) --network none --cap-drop=ALL $(DOCKER_USER) \
		-e HOME=/tmp \
		-v "$(CURDIR)/reports:/reports:ro" \
		"$(PY_IMAGE)" python3 -c 'import json, pathlib, sys; p = pathlib.Path("/reports/zap-report.json"); assert p.is_file(), "missing zap-report.json"; data = json.loads(p.read_text(encoding="utf-8")); sites = data.get("site") or []; high = [a for s in sites for a in (s.get("alerts") or []) if int(a.get("riskcode", 0)) >= 3]; print(f"ZAP DAST alerts checked: high_or_critical={len(high)}"); sys.exit(1 if high else 0)'

qa-perf: ## Compuerta QA-11X L10 (k6 smoke/load autenticado contra Control Plane efímero)
	@mkdir -p "$(CURDIR)/reports"
	@trap 'docker compose -f "$(QA_COMPOSE_FILE)" --profile load down -v --remove-orphans' EXIT INT TERM; \
	QA_UID=$$(id -u) QA_GID=$$(id -g) docker compose -f "$(QA_COMPOSE_FILE)" --profile load up -d --wait --wait-timeout 90 api && \
	QA_UID=$$(id -u) QA_GID=$$(id -g) docker compose -f "$(QA_COMPOSE_FILE)" --profile load run --rm -T k6-smoke

qa-perf-fleet: ## Compuerta QA-11X L10 (k6 carga concurrente de flota: 20 agentes, 2 workers, PG rate-limit)
	@mkdir -p "$(CURDIR)/reports"
	@trap 'docker compose -f "$(QA_COMPOSE_FILE)" --profile load-fleet down -v --remove-orphans' EXIT INT TERM; \
	export QA_UID=$$(id -u) QA_GID=$$(id -g) \
		HOSTGRID_UVICORN_WORKERS=2 \
		HOSTGRID_ENABLE_EMBEDDED_WORKER=false \
		HOSTGRID_RATE_LIMIT_BACKEND=postgres \
		HOSTGRID_AUTH_RATE_LIMIT_PER_MIN=200 \
		HOSTGRID_METRICS_MULTIPROC_DIR=/tmp/hostgrid-metrics; \
	docker compose -f "$(QA_COMPOSE_FILE)" --profile load-fleet up -d --wait --wait-timeout 90 api && \
	docker compose -f "$(QA_COMPOSE_FILE)" --profile load-fleet run --rm -T --no-deps k6-fleet

qa-chaos: ## Compuerta QA-11X L12 (observabilidad Prometheus + caos socketless chaos-proxy + carga + verificación WORM)
	@mkdir -p "$(CURDIR)/reports"
	@trap 'docker compose -f "$(QA_COMPOSE_FILE)" --profile chaos down -v --remove-orphans' EXIT INT TERM; \
	QA_UID=$$(id -u) QA_GID=$$(id -g) docker compose -f "$(QA_COMPOSE_FILE)" --profile chaos up -d --wait --wait-timeout 90 api prometheus chaos-proxy && \
	QA_UID=$$(id -u) QA_GID=$$(id -g) docker compose -f "$(QA_COMPOSE_FILE)" --profile chaos run --rm -T -e API_BASE_URL=http://chaos-proxy:18080 k6-smoke && \
	QA_UID=$$(id -u) QA_GID=$$(id -g) docker compose -f "$(QA_COMPOSE_FILE)" --profile chaos run --rm -T --no-deps --entrypoint python3 api -c 'import json, urllib.request; d=json.loads(urllib.request.urlopen("http://prometheus:9090/api/v1/query?query=up%7Bjob%3D%22hostgrid_qa%22%7D", timeout=5).read()); assert d["status"]=="success" and d["data"]["result"] and d["data"]["result"][0]["value"][1]=="1", d; print("Prometheus scrape up==1 verified post-chaos")'

qa-calm: ## Valida arquitectura FINOS CALM y controles obligatorios
	@"$(CURDIR)/.agents/scripts/validate_calm_architecture.sh" --arch architecture/hostgrid.calm.json --profile generic

qa-ast: ## Actualiza el grafo AST Graphify en Docker efímero
	@"$(CURDIR)/scripts/actualizar-grafos-graphify.sh"

certify: ## Ejecuta compuerta de certificación QA-11X local estricta
	@"$(CURDIR)/.agents/scripts/certify_task_completion.sh" --strict

clean-cache: ## Limpia cachés técnicas de Nivel 1 (conserva reportes e imágenes Docker)
	@"$(CURDIR)/scripts/limpieza.sh"

qa-clean: clean-cache ## Alias de limpieza de cachés QA-11X

qa-all: qa-lint qa-unit qa-parity qa-contracts scan-trivy qa-calm certify ## Pirámide QA-11X completa (sin git push)

up: ## Levanta el stack de Control Plane + DB + Frontend con Docker Compose
	@test -f "$(ENV_FILE)" || { echo "Falta $(ENV_FILE). Copie deploy/.env.example y configure secretos."; exit 1; }
	docker compose --env-file "$(ENV_FILE)" -f "$(COMPOSE_FILE)" up -d --build

down: ## Detiene los servicios de HostGrid
	@if [ -f "$(ENV_FILE)" ]; then \
		docker compose --env-file "$(ENV_FILE)" --profile relay --profile worker -f "$(COMPOSE_FILE)" down; \
	else \
		POSTGRES_PASSWORD=unused \
		HOSTGRID_APP_DB_PASSWORD=unused_placeholder_for_down_only \
		HOSTGRID_AUDIT_HMAC_KEY=unused_placeholder_audit_hmac_key_012345 \
		HOSTGRID_JWT_SECRET=unused_placeholder_secret_for_down_only \
			docker compose --profile relay --profile worker -f "$(COMPOSE_FILE)" down; \
	fi

logs: ## Muestra logs en vivo de los servicios de HostGrid
	@if [ -f "$(ENV_FILE)" ]; then \
		docker compose --env-file "$(ENV_FILE)" -f "$(COMPOSE_FILE)" logs -f --tail=100; \
	else \
		POSTGRES_PASSWORD=unused \
		HOSTGRID_APP_DB_PASSWORD=unused_placeholder_for_down_only \
		HOSTGRID_AUDIT_HMAC_KEY=unused_placeholder_audit_hmac_key_012345 \
		HOSTGRID_JWT_SECRET=unused_placeholder_secret_for_logs_only \
			docker compose -f "$(COMPOSE_FILE)" logs -f --tail=100; \
	fi

clean: ## Limpia artefactos compilados en dist/
	rm -rf "$(CURDIR)/dist"
