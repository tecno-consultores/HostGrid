# Historial de Cambios — HostGrid

Todos los cambios relevantes de HostGrid siguen el formato [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y versionado semántico.

## [Unreleased]

### Añadido
- **Publicación Multi-Arquitectura en Docker Hub (`scripts/build.sh`)**: compilación `linux/amd64,linux/arm64` con `docker buildx`, verificación de coherencia de versión, smoke tests no-root, escaneo obligatorio `Trivy image` (`0 HIGH/CRITICAL`) y publicación de `sinfallas/hostgrid-{server,web,relay}:{0.1.0,latest}` + target `make publish-images`.
- **Documentación Docker Hub por imagen**: creados `README.hostgrid-server.md`, `README.hostgrid-web.md` y `README.hostgrid-relay.md` en la raíz con especificaciones de puertos, variables de entorno, volúmenes, endurecimiento y ejemplos Compose.
- **Consola Web Hito 6 (Paridad API ↔ UI)**: panel `OpsTelemetryPanel` en `/operations` con visor de métricas Prometheus 0.0.4 (`GET /api/v1/ops/metrics`), historial responsivo accesible de entregas de webhooks HMAC-SHA256 (`GET /api/v1/alerts/deliveries`) y pruebas unitarias dedicadas (`Badges`, `ScoreTrendChart`, `OpsTelemetryPanel`, `prometheus.ts`) con soporte de cobertura `@vitest/coverage-v8`.
- **Endurecimiento de Builds y Reproducibilidad**: `web/.npmrc` (`ignore-scripts=true`, `engine-strict=true`), lockfile congelado `server/uv.lock` en `server/Dockerfile` (`uv export --frozen --no-dev`), bandera `-mod=readonly` en `relay/Dockerfile` y compilación Go, más configuración `.golangci.yml` y `web/stryker.conf.json`.
- **Gobernanza QA-11X Enterprise**: `.qa-11x.json` (`tier: enterprise`), `AGENTS.md`, `TESTING.md`, `SECURITY.md`, `ROADMAP.md`, `.github/CODEOWNERS`, modelo arquitectónico FINOS CALM (`architecture/hostgrid.calm.json`), ADRs en `docs/adr/`, fronteras AST (`.agents/boundaries.json`), `docker-compose.qa.yml` multi-capa (PG17, Karate, ZAP, k6, Locust, Pumba, BATS, Stryker/Mutmut), `lefthook.yml`, `.trivy.yaml`, scripts QA-11X y pruebas BATS para scripts shell.

### Cambiado
- Sincronizada la Hoja de Ruta en `README.md` (Hito 5, Hito 6 y Gobernanza QA-11X Enterprise) y diagrama de `ARCHITECTURE.md` (MCP implementado).
- Desacoplado `init_schema` en `server/app/db/schema.py` eliminando la dependencia cíclica `base.py <-> models.py` (`0` violaciones topológicas AST).

### Seguridad
- Actualizado el compilador Go en `relay/Dockerfile` y `Makefile` (`golang:1.22-alpine -> golang:1.27-alpine`, Go `1.27.4`) resolviendo 26 CVEs (`25 HIGH`, `1 CRITICAL`) de la biblioteca estándar de Go detectados por `Trivy image`.
- Actualizada `cryptography` (`45.0.7 -> 51.0.1`) y `react-router-dom` (`6.x -> 7.18.7`) resolviendo 5 CVEs `HIGH` (`CVE-2026-26007`, `CVE-2026-69247`, `CVE-2026-69249`, `GHSA-537c-gmf6-5ccf`, `CVE-2026-139998`) y fijada `opentelemetry-api<1.46.0` en `server/uv.lock` (`Trivy: 0 HIGH/CRITICAL`).

## [0.1.0] — 2026-11-28

### Añadido
- **Agente y Relay DMZ estáticos en Go (`CGO_ENABLED=0`)**:
  - `hostgrid-agent` (`amd64`, `arm64`, `386`) con enrolamiento, escaneo continuo, rotación automática de credencial (`rotate-credential`), modo daemon *pull* de parches (`Safe Mode` + *rollback*) y exportación *air-gapped* `.bundle` firmada con Ed25519 / HMAC.
  - `hostgrid-relay` (`amd64`, `arm64`) como proxy inverso HTTPS DMZ con mTLS opcional, caché local de tool bundles verificados Ed25519/SHA-256 y `healthcheck`.
  - Colector POSIX `agentless/collect_posix.sh` sin dependencias externas e instaladores `systemd` y `SysVinit`.
- **Control Plane FastAPI + PostgreSQL 17 + Bitácora WORM**:
  - Migraciones explícitas Alembic `0001`–`0005`, serialización WORM mediante `pg_advisory_xact_lock`, esquema estricto `StrictBaseModel` (`extra="forbid"`, Unicode `NFKC`), revocación de JWT (`revoked_tokens`, `token_version`) y rotación/revocación de credenciales por host.
  - Motor de análisis CVE distro-aware (DPKG/RPM/APK + parseo offline OSV JSON, Trivy JSON y OVAL XML), catálogo EOL offline actualizable (`/api/v1/eol`), detección de *drift*, y exportación de reportes JSON, SARIF 2.1.0, Markdown y HTML.
  - Gobernanza de parcheo `Maker-Checker` con pre-verificación de repositorios, `Dry-Run` obligatorio, oleadas canario progresivas y Safe Mode.
- **Servidor MCP (JSON-RPC 2.0)**:
  - Endpoints HTTP (`POST /api/v1/mcp`) y CLI stdio autenticado (`python -m app.mcp --stdio`) con 9 herramientas de solo lectura y compuerta `propose_patch_plan` regida por RBAC en capa de servicios.
- **MFA TOTP (RFC 6238), Vault AES-256-GCM y Endurecimiento Hito 5**:
  - `VaultCryptoEnvelope` AES-256-GCM con keyring versionado (`kid`), binding AAD, zeroización en memoria (`ephemeral_secret_buffer`) y rotación vía `/api/v1/vault/rotate-secrets`.
  - MFA TOTP 2 pasos con anti-replay (`mfa_last_totp_step`), 8 códigos de recuperación de un solo uso y **Step-Up MFA** (`X-HostGrid-StepUp-Code`) en aprobaciones/ejecución de planes y rotación de secretos en Vault.
  - Verificación Argon2id en tiempo constante, historial de contraseñas (profundidad configurable `HOSTGRID_PASSWORD_HISTORY_DEPTH=5`), bloqueo configurable (`HOSTGRID_MAX_FAILED_LOGINS`, `HOSTGRID_LOCKOUT_MINUTES`), parser OVAL migrado a `defusedxml`, cabeceras HTTP OWASP (OSHP) en FastAPI/Nginx y `proxy_ssl_protocols TLSv1.3;`.
- **Consola Web React/TypeScript (WCAG 2.1 AA)**, empaquetado nativo `.deb`/`.rpm` (`make package-linux`), generador SBOM **CycloneDX 1.5** firmado Ed25519 (`make sbom`), suites en Docker (Go, Python `>=95%` cobertura, Vitest, PostgreSQL 17, E2E full-stack TLS 1.3/mTLS, Trivy `0 HIGH/CRITICAL`) y workflows `.github/workflows/ci.yml` + `release.yml`.
- **Operación en Producción, Observabilidad y Alertas (Hito 6)**:
  - *Rate limiting* por ventana deslizante (`429` + `Retry-After`) en autenticación/enrolamiento tanto en FastAPI como en Nginx (`limit_req_zone`).
  - Logging estructurado JSON, correlación `X-Request-ID`, métricas Prometheus (`/metrics` protegido por token y `/api/v1/ops/metrics` autenticado).
  - Mantenimiento `POST /api/v1/ops/maintenance/prune`, scripts Docker PostgreSQL 17 `scripts/backup-postgres.sh` / `scripts/restore-postgres.sh` con SHA-256 + conteo WORM, y webhooks salientes HMAC-SHA256 con secreto en Vault y guardia SSRF.
