# Historial de Cambios — HostGrid

Todos los cambios relevantes de HostGrid siguen el formato [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y versionado semántico.

## [Unreleased]

### Cambiado
- **Gobernanza QA-11X v3.30.0 y paridad documental (`D-01`..`D-05`)**:
  - Restauradas las adaptaciones de descubrimiento del monorepo HostGrid (`server/`, `web/`, `agent/`, `relay/`, `*_test.go`) sobre los scripts `.agents/scripts/` v3.30.0, alineado el digest fijado de `sinfallas/base-python-uv:3.15`, corregido el escape de `100%%` en `verify_roadmap_consistency.py` y actualizado `architecture/hostgrid.calm.json` a `QA-11X v3.30.0`.
  - **`hostgrid-relay` (`D-02`)**: soporte simultáneo y fail-closed para `--max-cache-bytes`/`HOSTGRID_RELAY_MAX_CACHE_BYTES` (`536870912`) y `--max-cache-mb`/`HOSTGRID_RELAY_MAX_CACHE_MB` (`512`) rechazando valores `<= 0` o conflictos explícitos.
  - **Ejecución directa de `make` (`D-04`)**: invocación directa de `make` en CI, hooks y scripts para targets Docker, manteniendo `scripts/make-in-docker.sh` en modo fail-closed restringido a targets puros sin Docker.
  - **Documentación técnica sincronizada**: actualizados `README.md`, `README.hostgrid-{server,web,relay}.md`, `ARCHITECTURE.md`, `SPEC.md` (`22/22` tablas y `73/73` endpoints), `SECURITY.md` y `TESTING.md` (matriz de 14 capas).

### Seguridad
- **RBAC de sobrescritura de tool bundles (`D-05`)**: `POST /api/v1/bundles/register` mantiene `operator+` para registrar nuevos bundles, pero exige rol `admin` (`403 Forbidden` + evento `AU-2` en bitácora WORM antes de escribir a disco/BD) para sobrescribir o reactivar un `(tool_name, version, arch)` existente.

### Eliminado
- **Configuración huérfana `web/.lighthouserc.json` (`D-03`)**: eliminada al no estar ejecutada ni instalada (`@lhci/cli` ausente); `TESTING.md` L07 refleja exclusivamente la compuerta real Playwright Chromium + `@axe-core/playwright` + `web/e2e/accessibility.e2e.ts`.
- **Política de publicación estrictamente local + Launchpad PPA:** eliminado `.github/workflows/release.yml` (manteniendo únicamente `.github/workflows/ci.yml` como compuerta de calidad en GitHub Actions), delegando la generación de artefactos a ejecución local (`make package-linux`, `make sbom`) y los paquetes `.deb` independientes a Launchpad PPA (`ppa:sinfallas/stuff`: `hostgrid-agent` y `hostgrid-relay`), con regresión en `test/shell_scripts.bats`.

## [0.3.2] — 2026-12-23

### Corregido
- **CI/CD E2E full-stack (`scripts/integration-e2e.sh` y `deploy/docker-compose.integration.yml`)**: montado explícitamente `-v "$TMP_DIR:$TMP_DIR"` en las invocaciones Docker de `deploy/generate-pki.sh` y `tools-packaging/build_lynis_bundle.sh` tras aislar `TMP_DIR` bajo `/tmp/hostgrid-e2e-$$`, y añadido `HOSTGRID_E2E_AUDIT_HMAC_KEY` → `HOSTGRID_AUDIT_HMAC_KEY` en el stack de integración y `Makefile` (`validate-compose`) para cumplir el guardia fail-closed de producción.

## [0.3.1] — 2026-12-22

### Seguridad
- **Hardening Ola 0 (`SEG-01`, `SEG-02`, `SEG-03`, `SEG-04`, `SEG-10..14`, `SEG-18`, `ARQ-01`, `ARQ-03`, `ARQ-08`, `ARQ-12`)**:
  - **Cero montajes `/var/run/docker.sock` (`SEG-02`/`SEG-03`/`ARQ-01`)**: reemplazado `pumba` en `docker-compose.qa.yml` y `Makefile` (`qa-chaos`) por un `chaos-proxy` HTTP no-root (`UID 10001`, `read_only: true`, `cap_drop: ALL`) sin socket Docker; eliminado `/var/run/docker.sock` y `DOCKER_GID` de `scripts/make-in-docker.sh`; fijados digests `@sha256:` en `deploy/Dockerfile.make`, `deploy/Dockerfile.packager`, `scripts/integration-e2e.sh` (usando `/tmp/hostgrid-e2e-$$`) y `scripts/test-postgres.sh`.
  - **Separación de privilegios PostgreSQL 17 y cadena WORM HMAC-SHA256 (`SEG-11`)**: nuevo servicio `db-migrate` one-shot y `server/app/db/role_bootstrap.py` con rol runtime `hostgrid_app` (`NOSUPERUSER NOBYPASSRLS`) para `server` y `worker`; `HOSTGRID_AUDIT_HMAC_KEY` obligatorio (`>=32` caracteres) en producción encadenando `audit_logs` vía HMAC-SHA256 (`server/app/services/worm.py`).
  - **Anti-spoofing de proxy y fail-fast multi-worker (`SEG-10`/`ARQ-03`)**: resolución *rightmost untrusted hop* con validación CIDR de peer (`HOSTGRID_TRUSTED_PROXY_CIDRS`) en `rate_limit.py`; `_is_https_request()` ignora `X-Forwarded-Proto` cuando `trust_proxy_headers=False`; fail-fast en `Settings` y `server/docker-entrypoint.sh` si `HOSTGRID_UVICORN_WORKERS > 1 && HOSTGRID_RATE_LIMIT_BACKEND == "memory"`.
  - **Ed25519 fail-closed, anti-tar-bomb y timeout de subida sincronizado (`SEG-12`/`ARQ-12`)**: `tool_bundles.py` rechaza fail-closed cualquier `signature_b64` cuando falta `HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64` y aplica lectura por flujo con techo de bytes descomprimidos y miembros (`MAX_TAR_MEMBERS=2000`); sincronizado timeout a `180s` en `web/src/api/client.ts` (`UPLOAD_TIMEOUT_MS`) y `web/docker-entrypoint.sh`.
  - **SSRF endurecido, sesiones privilegiadas, worker metrics y rotura de ciclo CVE (`SEG-13`/`SEG-14`/`ARQ-08`)**: `alerts_service.py` desenvuelve IPv4-mapped IPv6 y rechaza `not addr.is_global` (CGNAT `100.64.0.0/10`, Alibaba IMDS `100.100.100.200`); TTL absoluto de sesión `sat`, idle timeout de 10m para `admin`/`approver` y purga total de almacenamiento en `logout()` (`AuthContext.tsx`); `worker.py` conectado a `MetricsRegistry`, `syslog_sink.py` con `threading.Condition` no bloqueante y extracción de `server/app/services/cve/ecosystems.py` rompiendo el ciclo `feed_parsers ↔ matcher`.
  - **Compuerta Mode 1 (`$0` offline) MCP Tool-Poisoning, WCAG 2.2 y mutación ampliada (`SEG-18`/`QA-01..09`)**: nuevas pruebas `server/tests/test_ola0_hardening_and_mcp_poisoning.py`, `web/src/__tests__/main.test.tsx`, umbral `branches: 95` en `web/vitest.config.ts`, `pointer-coarse:min-h-[44px]` en `Layout.tsx`/`PaginationBar.tsx`, expansión de `[tool.mutmut]` en `server/pyproject.toml`, `scripts/verificar-secretos.sh` con rechazo de `.env*` con permisos > `0600`, modelo FINOS CALM `architecture/hostgrid.calm.json` actualizado (`10/10/7`) y especificación EARS `docs/specs/features/v031-ola0-hardening-and-ha.spec.md`.
- **Imágenes base Docker sin CVEs (`0 HIGH/CRITICAL` en Trivy OCI)**: actualizados los digests fijados a `golang:1.27.5-alpine3.25` (mitiga `CVE-2026-97044`, `97048`, `97049`, `97050`, `97053`), `alpine:3.25.1`, `python:3.12.16-alpine3.25` y `nginx:1.30.9-alpine`, y añadido `apk upgrade --no-cache` en `server/Dockerfile` y `relay/Dockerfile` (mitiga `CVE-2026-124747` en `busybox`).

### Corregido
- **CI/CD GitHub Actions (`test-e2e-stack`, `HostGrid Release` y `qa-e2e-browser`)**: añadido el servicio endurecido `worker` bajo `profiles: [worker]` en `deploy/docker-compose.integration.yml` para restaurar la compatibilidad con el overlay `deploy/docker-compose.syslog.yml` (corrige `service "worker" has neither an image nor a build context specified`); ampliado `make validate-compose` y `test/shell_scripts.bats` para validar la combinación `integration + syslog` con y sin `--profile worker`; endurecidos los healthchecks `pg_isready -h 127.0.0.1` en `docker-compose.qa.yml`, `deploy/docker-compose.yml`, `deploy/docker-compose.integration.yml` y `scripts/test-postgres.sh` (eliminando la condición de carrera en socket Unix durante `initdb`); añadido `--no-deps` y volcado automático de logs en fallo en `make qa-e2e-browser`; y actualizado `actions/checkout` fijado por SHA-40 a `v7.0.1` (Node.js 24 nativo, manteniendo `persist-credentials: false`).

## [0.3.0] — 2026-12-21

### Añadido
- **Preparación Multi-Worker / HA y Carga Realista de Flota (`0008_v030_pg_rate_limit`)**:
  - **Rate Limiter Compartido en PostgreSQL `UNLOGGED` (`rate_limit_hits`)**: nueva migración Alembic `0008_v030_pg_rate_limit`, tabla `UNLOGGED` sin sobrecarga WAL, `PostgresRateLimiter` serializado por bucket con `pg_advisory_xact_lock`, selector `HOSTGRID_RATE_LIMIT_BACKEND=memory|postgres` sin añadir Redis/KeyDB, y purga automática integrada en `ops_service.py`.
  - **Serialización Multi-Worker de Migraciones y Bootstrap**: `server/alembic/env.py` protege `do_run_migrations` con `pg_advisory_lock(hashtext('hostgrid_alembic_migrate'))` (liberado siempre en `finally` incluso tras error) y `server/app/main.py` serializa el seeding inicial EOL/admin vía `pg_advisory_xact_lock`.
  - **Métricas Prometheus Multi-Worker y Despliegue Escalable**: `MetricsRegistry` agrega contadores atómicamente vía `HOSTGRID_METRICS_MULTIPROC_DIR` limpiando PIDs muertos; `server/docker-entrypoint.sh` soporta `HOSTGRID_RUN_MIGRATIONS`, `HOSTGRID_UVICORN_WORKERS` (desactivando el worker embebido cuando `> 1`) y `--dry-run`; `deploy/docker-compose.yml` añade servicio dedicado `worker` (`--profile worker`) con `python3 -m app.worker --healthcheck`.
  - **Prueba de Carga Concurrente de Flota (`make qa-perf-fleet`)**: nuevo escenario `tests/load/fleet_ingestion.k6.js` + servicio `k6-fleet` en `docker-compose.qa.yml` que enrola 20 agentes simultáneos y ejecuta *heartbeats* + snapshots de 250 paquetes contra 2 workers Uvicorn con `HOSTGRID_RATE_LIMIT_BACKEND=postgres` verificando integridad WORM al finalizar.
- **Estabilidad Operativa Día 2 sobre PostgreSQL 17 (`0007_v030_outbox_and_jobs`)**:
  - **Outbox Transaccional de Webhooks (`webhook_outbox`)**: `dispatch_alert_event` persiste entregas productivas en BD sin bloquear la petición HTTP y el worker cooperativo (`FOR UPDATE SKIP LOCKED`) reintenta con *backoff* exponencial (`5s → 30s → 2m → 10m → 30m`) hasta entrega o transición a `dead_letter`.
  - **Cola de Trabajos Asíncronos (`background_jobs` + `app.worker`)**: `POST /api/v1/cves/rescan-fleet?async_mode=true` (`202 Accepted` con progreso por lotes de 20 hosts sin N+1), `GET /api/v1/ops/jobs`, `GET /api/v1/ops/jobs/{job_id}`, worker embebido en `lifespan` o proceso independiente `python -m app.worker`, y programación automática periódica de retención (`ops.retention_prune`).
  - **Retención Automática y Simulación `dry_run`**: `POST /api/v1/ops/maintenance/prune?dry_run=true|false` purga en lotes snapshots antiguos (preservando siempre `HOSTGRID_MIN_SNAPSHOTS_PER_HOST >= 5` por servidor y respetando todas las FKs), `alert_deliveries` e `idempotency_records`, más índice compuesto `ix_snapshots_host_ingested_at`.
  - **Syslog SIEM Post-Commit y TLS 1.3 (RFC 5425)**: `append_audit_log` emite eventos SIEM únicamente tras `COMMIT` confirmado (descartando en `ROLLBACK` vía hooks SQLAlchemy), soporta `tls://host:port` con framing octet-counted RFC 5425 y `HOSTGRID_SYSLOG_CA_CERT`, y expone `hostgrid_syslog_dropped_total` + gauges de colas en Prometheus.
  - **Consola Web**: disparo de re-escaneo CVE en segundo plano con progreso y refresco dual en `CveSearchPage`, botón `"Simular retención"` con contadores completos en `AlertWebhooksSection`, y panel de trabajos asíncronos + estados `retrying`/`dead_letter` en `OpsTelemetryPanel`.
- **Parcheo Real y Prefetch de Rollback Offline (`agent/`)**:
  - Prefetch activo no destructivo (`apt-get -q download`, `dnf download`, `zypper download`, `apk fetch`) en `SaveRollbackCacheWithPrefetch` e indicador `rollback_coverage` (`full_offline` / `partial_offline` / `online_only`) reportado desde `DryRunReport` y `AgentPatchJobResultRequest`.
  - Nueva suite real sin wrappers sintéticos `make test-patching-real` (`scripts/test-patching-real-distros.sh` + `agent/internal/updater/real_deb_test.go` bajo build tag `real_distro`) que verifica upgrade `apt-get`, detección Safe Mode y rollback real `dpkg -i` (`2.0.0 → 1.0.0`) sobre Debian efímero offline.
  - Ampliación de pruebas en `agent/`, `relay/`, BATS, Karate BDD (`test/api_test.feature`, `test/ui_business_flow.feature`), `web/.lighthouserc.json` y mutación `Mutmut` (`governance.py`, `scoring.py`, `rbac.py`, `versioning.py`).

### Corregido
- **Hardening CI/CD (`SEC-CI-ARTIPACKED-01`) y QA-11X**: añadido `with: persist-credentials: false` en todos los pasos `actions/checkout` de `.github/workflows/ci.yml` y `release.yml`, exclusión `!src/**/*.{unit,spec,test}.*` en `web/stryker.conf.json`, actualización del digest de `sinfallas/base-node-ionic:26` en `.agents/scripts/validate_calm_architecture.sh`, y `reports/` añadido a `.gitignore`.
- **Escaneo Trivy OCI e imágenes Docker base (`0 HIGH/CRITICAL`)**: corregido `scripts/build.sh` para exportar directorios OCI descomprimidos (`type=oci,tar=false,dest=...`, compatibles con `trivy image --input`), actualizada la prueba de regresión en `test/shell_scripts.bats`, y actualizadas las bases fijadas por SHA-256 en `relay/Dockerfile` (`alpine:3.25`), `web/Dockerfile` (`nginx:1.30-alpine` + `apk upgrade --no-cache`) y `server/Dockerfile` (`python:3.12-alpine` + `ghcr.io/astral-sh/uv:0.13.15`) eliminando vulnerabilidades OS EOL (`CVE-2026-140044`, etc.).
- **Permisos ejecutables en Git (`100755`) y CI de GitHub Actions**: restaurado el bit ejecutable (`100755`) en el índice de Git de los 48 scripts afectados por el commit `51ad6a8` (corrigiendo `Permission denied` / código `126` en `./scripts/verificar-secretos.sh` y workflows), actualizado el digest SHA-256 obsoleto de `sinfallas/base-bash-qa` en `Makefile` y `scripts/verificar-secretos.sh`, y añadida prueba de regresión en `test/shell_scripts.bats`.

## [0.2.0] — 2026-12-04

### Añadido
- **Logging Dual y Syslog RFC 5424 Real**: rotación `json-file` (`10m × 5`) por defecto en `deploy/docker-compose.yml`, overlay oficial `deploy/docker-compose.syslog.yml` (`driver: syslog`, `syslog-format: rfc5424`, `tag: hostgrid/{{.Name}}`), sink SIEM `HOSTGRID_SYSLOG_SIEM_URL` en `server/app/core/syslog_sink.py` (`udp://`/`tcp://`) y logging SysVinit con `logger`/logrotate.
- **Ciclo de Vida CRUD Completo y Paridad 100% API ↔ UI**:
  - Nuevos endpoints REST: `POST /api/v1/auth/refresh`, `POST /api/v1/auth/mfa/recovery-codes/regenerate`, `GET/DELETE /api/v1/enrollments/tokens`, `PATCH/DELETE /api/v1/hosts/{host_id}`, `GET/PATCH /api/v1/bundles`, `POST /api/v1/patching/plans/{plan_id}/cancel`, `PATCH /api/v1/alerts/webhooks/{webhook_id}` y `summary` SQL global (`FleetKpiSummary`) en `GET /api/v1/hosts`.
  - Consola Web modularizada (`pages/governance/*`, `pages/host-detail/*`, `pages/operations/*`), vista `/telemetry` para `viewer+`, paginación real `PaginationBar` en las 7 tablas, código QR TOTP SVG offline (ISO/IEC 18004) con botón explícito `"Generar secreto TOTP"`, entrada Step-Up MFA de 24 caracteres y cierre automático por inactividad de 15 minutos.
- **Parcheo Gobernado Ampliado y Soporte SUSE (`zypper`)**:
  - Verificación activa de repositorios y GPG (`access_ok` + `gpg_verified`), caché offline de rollback por plan (`/var/lib/hostgrid/rollback/<plan_id>/`), comprobación real de estado de servicios en SysVinit/OpenRC, rollback con contexto desacoplado (`context.WithoutCancel`) y soporte completo de `zypper`.
  - Estado `FAILED_DRY_RUN` y `CANCELLED` en `PatchPlan`, caché local SHA-256 de feeds CVE en `HOSTGRID_CVE_CACHE_DIR` y generación de SBOM CycloneDX 1.5 exacto desde lockfiles (`uv.lock`, `package-lock.json`, `go.mod`).
- **Suite E2E Real (Chromium Playwright + `@axe-core/playwright` + Syslog RFC 5424 + Patching en Vivo)**:
  - Target `make qa-e2e-browser`: 4 specs en Chromium headless real (login + `<dialog>` nativo `showModal()` + QR offline + STIG lockout `401×3→423`, ingesta `.bundle`/`collect_posix.sh` + `ScoreTrendChart` `getBBox()` + 4 descargas reales + revocación, parcheo multi-rol + Step-Up 19 chars + WORM, telemetría Prometheus `{id}` + subida 45 MB por Nginx `201` + `0` violaciones WCAG 2.2 AA en 6 rutas + geometría responsive).
  - `scripts/integration-e2e.sh` extendido con colector RFC 5424 real (verificando `deploy/docker-compose.syslog.yml` y `HOSTGRID_SYSLOG_SIEM_URL`) y ciclo `hostgrid-agent patch` en vivo hasta `COMPLETED` con caché de rollback y WORM íntegro.
  - Mutación real en ambos stacks (`make qa-mutation`: `mutmut` en `server/` + `Stryker` en `web/` con `MSI >= 80%`) y cobertura frontend `>= 95%` líneas/stmts/funciones y `>= 90%` ramas con exportación LCOV normalizada para `verify_diff_coverage`.

### Cambiado
- **Coherencia de Versión y Licencias**: unificada la versión `0.2.0` y cabecera SPDX `GPL-3.0-only` en todo el repositorio (`server/`, `web/`, `agent/`, `relay/`, `Makefile`, `deploy/`, `scripts/build.sh` y workflows).
- **Relay DMZ Endurecido (`hostgrid-relay`, Go `1.27`)**: arranque fail-closed exigiendo TLS 1.3 entrante (`--allow-insecure-http` restringido a loopback), caché de bundles en streaming desde disco (`http.ServeContent`) con deduplicación `singleflight`, cuota LRU configurable (`--max-cache-bytes`, 512 MiB) y `AuthCacheTTL=30s`.
- **Plan B Agentless (`agentless/collect_posix.sh`)**: compatibilidad POSIX estricta verificada en BusyBox `ash` sin dependencias modernas, escape JSON seguro y validación directa contra `POST /api/v1/snapshots/import-agentless`.
- **Nginx Web (`web/docker-entrypoint.sh`)**: `tmpfs /tmp:size=96M` para soportar cargas reales de bundles portables de hasta 50 MB (`client_max_body_size 55m`), verificación estricta de certificados upstream y `README.md`/`README.hostgrid-*.md` sincronizados.
- **Publicación Multi-Arquitectura (`scripts/build.sh`) y Documentación Docker Hub**: compilación `linux/amd64,linux/arm64` con `docker buildx`, `--check-version-only`, smoke tests no-root, escaneo `Trivy image` (`0 HIGH/CRITICAL`) y guías `README.hostgrid-{server,web,relay}.md`.
- **Gobernanza QA-11X Enterprise**: validadores de paridad ORM (`19/19` tablas), API ↔ UI (`0` huérfanos), UI (`0` huérfanos), FINOS CALM offline, Karate BDD, k6, OWASP ZAP OpenAPI, Pumba chaos + Prometheus `up==1`, auditoría completa de secretos en `make qa-lint` (`./scripts/verificar-secretos.sh .` en paridad con CI) y eliminación de archivos huérfanos (`locustfile.py`).

### Seguridad
- **Controles DISA STIG V6R5**: contraseñas mínimas de `15` caracteres, bloqueo tras `3` intentos fallidos (`15` min, `423 Locked`), JWT de `15` minutos + `/api/v1/auth/refresh`, migración `0006` con trigger PostgreSQL `trg_audit_logs_worm_immutable` (`BEFORE UPDATE OR DELETE`), auditoría `AU-2` de eventos de fallo, y fail-fast en `HOSTGRID_ENV=production` si se configura SQLite o `HOSTGRID_VAULT_KEYRING_JSON` vacío.
- **Criptografía `.bundle` y Supply Chain**: derivación **HKDF-SHA256** para firmas `hmac_host` (`salt=hostgrid-bundle-hmac-v1`), actualización de compilador Go a `1.27`, `cryptography` `51.0.1`, `react-router-dom` `7.18.7`, `opentelemetry-api<1.46.0` y Trivy `0 HIGH/CRITICAL`.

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
