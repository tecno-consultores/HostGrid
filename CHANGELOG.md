# Historial de Cambios — HostGrid

Todos los cambios relevantes de HostGrid siguen el formato [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y versionado semántico.

## [Unreleased]

### Corregido
- **CI/CD GitHub Actions (`test-e2e-stack`, `HostGrid Release` y `qa-e2e-browser`)**: añadido el servicio endurecido `worker` bajo `profiles: [worker]` en `deploy/docker-compose.integration.yml` para restaurar la compatibilidad con el overlay `deploy/docker-compose.syslog.yml` (corrige `service "worker" has neither an image nor a build context specified`); ampliado `make validate-compose` y `test/shell_scripts.bats` para validar la combinación `integration + syslog` con y sin `--profile worker`; endurecidos los healthchecks `pg_isready -h 127.0.0.1` en `docker-compose.qa.yml`, `deploy/docker-compose.yml`, `deploy/docker-compose.integration.yml` y `scripts/test-postgres.sh` (eliminando la condición de carrera en socket Unix durante `initdb`); añadido `--no-deps` y volcado automático de logs en fallo en `make qa-e2e-browser`; y actualizado `actions/checkout` fijado por SHA-40 a `v7.0.1` (Node.js 24 nativo, manteniendo `persist-credentials: false`).

### Seguridad
- **Imágenes base Docker sin CVEs (`0 HIGH/CRITICAL` en Trivy OCI)**: actualizados los digests fijados a `golang:1.27.5-alpine3.25` (mitiga `CVE-2026-97044`, `97048`, `97049`, `97050`, `97053`), `alpine:3.25.1`, `python:3.12.16-alpine3.25` y `nginx:1.30.9-alpine`, y añadido `apk upgrade --no-cache` en `server/Dockerfile` y `relay/Dockerfile` (mitiga `CVE-2026-124747` en `busybox`).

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
