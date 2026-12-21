# 🗺️ Hoja de Ruta — HostGrid

| Hito | Alcance | Prioridad | Estado | Progreso |
| :--- | :--- | :--- | :--- | :--- |
| **Fase 0–1** | MVP Offline-First: Control Plane FastAPI, Agente Go estático, Agentless POSIX y Consola Web | Alta | ✅ Completado | `100%` |
| **Fase 2** | Parsers CVE offline (OSV/Trivy/OVAL), rescan global y reportes Markdown/HTML/SARIF | Alta | ✅ Completado | `100%` |
| **Fase 3** | Parcheo Gobernado Maker-Checker, Safe Mode + rollback, Relay DMZ estático y RBAC | Alta | ✅ Completado | `100%` |
| **Bloque 3** | Servidor MCP JSON-RPC 2.0 sobre RBAC, catálogo EOL offline y paquetes `.deb`/`.rpm` | Alta | ✅ Completado | `100%` |
| **Hito 5** | MFA TOTP RFC 6238, Step-Up MFA, Vault AES-256-GCM, OSHP, `defusedxml` y CycloneDX 1.5 | Alta | ✅ Completado | `100%` |
| **Hito 6** | Rate limiting, métricas Prometheus, backup/restore PG17, webhooks HMAC-SHA256 y UI operativa | Alta | ✅ Completado | `100%` |
| **Gobernanza QA-11X** | Tier `enterprise`, FINOS CALM, ADRs, lockfiles congelados, BATS, pirámide QA Docker y tag `v0.1.0` | Alta | ✅ Completado | `100%` |
| **Hito 7** | Release `v0.2.0`: DISA STIG V6R5, Syslog RFC 5424, Parcheo `zypper`/Rollback, Paridad 100% UI y E2E Real | Alta | ✅ Completado | `100%` |
| **Hito 8** | Estabilidad Día 2 (`0007`): Retención BD, Outbox/Jobs PG17 `SKIP LOCKED`, Syslog Post-Commit TLS 1.3 y Parcheo Real Debian | Alta | ✅ Completado | `100%` |
| **Hito 9** | Escala Multi-Worker / HA (`0008`): Lock Alembic PG, Rate Limit `UNLOGGED`, Métricas Multiproc, Worker Dedicado y Carga k6 de Flota | Alta | ✅ Completado | `100%` |

## ✅ Fase 0–1: MVP Offline-First
- [x] Estructura del monorepo, `ARCHITECTURE.md`, `SPEC.md`, `Makefile` dockerizado y Compose endurecido.
- [x] Control Plane FastAPI + SQLAlchemy 2.0 + Alembic + parser Lynis + EOL + CVE + Drift + WORM SHA-256.
- [x] Agente Go `CGO_ENABLED=0` (`amd64`/`arm64`/`386`), recolector POSIX `agentless/collect_posix.sh` y consola Web.

## ✅ Fase 2: Motor CVE Offline y Reportes Ejecutivos
- [x] Ingesta offline OSV JSON, Trivy JSON y OVAL XML + re-evaluación global de flota (`/api/v1/cves/*`).
- [x] Exportación por host en JSON, SARIF 2.1.0, Markdown y HTML imprimible anti-XSS.

## ✅ Fase 3: Parcheo Gobernado y Relay DMZ
- [x] Máquina de estados `PatchPlan` (Precheck, Dry-Run, Maker-Checker, oleadas canario, Safe Mode + rollback).
- [x] Binario estático `hostgrid-relay` sin claves privadas Ed25519 con caché verificada por SHA-256.

## ✅ Bloque 3: MCP, Catálogo EOL y Empaquetado Linux
- [x] Servidor MCP (`POST /api/v1/mcp` y `--stdio`) con 9 tools read-only y compuerta `propose_patch_plan`.
- [x] Catálogo EOL offline (`/api/v1/eol*`) y paquetes nativos `.deb`/`.rpm` con `SHA256SUMS`.

## ✅ Hito 5: Endurecimiento de Seguridad y Cadena de Suministro
- [x] MFA TOTP RFC 6238, Step-Up MFA (`X-HostGrid-StepUp-Code`) y Vault AES-256-GCM con rotación por `kid`.
- [x] Cabeceras OWASP OSHP, `defusedxml`, historial de contraseñas Argon2id y SBOM CycloneDX 1.5 firmado Ed25519.

## ✅ Hito 6: Operación en Producción, Observabilidad y Alertas
- [x] *Rate limiting* deslizante (`429` + `Retry-After`), logs JSON con `X-Request-ID` y métricas Prometheus.
- [x] Scripts verificados PostgreSQL 17 (`backup-postgres.sh`, `restore-postgres.sh`) y webhooks HMAC-SHA256 con guardia SSRF.
- [x] Panel operativo en Consola Web (`/operations`) con métricas Prometheus (`/api/v1/ops/metrics`) e historial de entregas (`/api/v1/alerts/deliveries`).

## ✅ Gobernanza QA-11X Enterprise y Release `v0.1.0`
- [x] Tier `enterprise` en `.qa-11x.json`, `AGENTS.md`, `TESTING.md`, `SECURITY.md`, `.github/CODEOWNERS` y ADRs en `docs/adr/`.
- [x] Modelo FINOS CALM (`architecture/hostgrid.calm.json`), fronteras AST (`.agents/boundaries.json`) y `docker-compose.qa.yml`.
- [x] Lockfiles congelados (`server/uv.lock`, `web/package-lock.json`, `web/.npmrc`), `-mod=readonly`, pruebas BATS y certificación `certify_11x_gate`.

## ✅ Hito 7: Release `v0.2.0` — Remediación Integral QA-11X Enterprise
- [x] Coherencia de versión `0.2.0` y licencia SPDX `GPL-3.0-only` en todo el monorepo, `scripts/build.sh` endurecido (`--check-version-only`) y SBOM CycloneDX 1.5 exacto desde lockfiles.
- [x] Logging dual: `json-file` (`10m × 5`) por defecto en `deploy/docker-compose.yml`, overlay oficial `deploy/docker-compose.syslog.yml` (RFC 5424) y sink SIEM `HOSTGRID_SYSLOG_SIEM_URL`, verificados contra colector RFC 5424 real en `test-e2e-stack`.
- [x] Controles DISA STIG V6R5 completos: contraseñas `>= 15` chars, bloqueo a 3 intentos (`423 Locked`), JWT `15m` + renovación deslizante `/auth/refresh` + inactividad UI `15m`, migración `0006` + trigger PostgreSQL WORM `trg_audit_logs_worm_immutable`, auditoría `AU-2` de fallos y fail-fast en `HOSTGRID_ENV=production`.
- [x] Agente Go `1.27` + Relay DMZ: soporte `zypper` (SUSE), verificación activa `gpg_verified`, caché offline de rollback `/var/lib/hostgrid/rollback/`, estado real de servicios SysVinit/OpenRC, rollback con contexto desacoplado, Relay fail-closed TLS 1.3 con caché streaming LRU y `singleflight`, y `agentless/collect_posix.sh` POSIX estricto.
- [x] Paridad 100% API ↔ UI, ciclo de vida CRUD completo, paginación real, KPIs SQL globales, vista `/telemetry`, modularización de páginas, QR SVG offline, Step-Up 24 chars, cobertura `web >= 95%` + mutación `Mutmut`/`Stryker` (`MSI >= 80%`) y suite real Chromium Playwright + `@axe-core/playwright` WCAG 2.2 AA (`0` violaciones).

## ✅ Hito 8: Estabilidad Operativa Día 2 y Parcheo Real (`Pre-v0.3.0`)
- [x] Hardening CI/CD (`persist-credentials: false` en todos los workflows), higiene `.gitignore`, `web/stryker.conf.json` y digest actualizado de validación CALM.
- [x] Migración Alembic `0007_v030_outbox_and_jobs`: tablas `background_jobs` y `webhook_outbox` (`FOR UPDATE SKIP LOCKED`), índice `ix_snapshots_host_ingested_at`, retención automática por lotes con simulación `dry_run`, worker embebido + `python -m app.worker` y rescan CVE asíncrono (`202 Accepted` + `/api/v1/ops/jobs*`).
- [x] Syslog SIEM post-commit vía hooks SQLAlchemy (`after_commit`/`after_rollback`) con soporte TLS 1.3 RFC 5425 y métrica `hostgrid_syslog_dropped_total`.
- [x] Prefetch activo de rollback offline en `hostgrid-agent`, indicador `rollback_coverage` y suite real `make test-patching-real` (`apt-get`/`dpkg` sin wrappers sintéticos en Debian efímero), junto con ampliación de cobertura Go, BATS, Karate BDD y `Mutmut`.

## ✅ Hito 9: Preparación Multi-Worker / HA y Carga Realista de Flota (`Pre-v0.3.0`)
- [x] Migración Alembic `0008_v030_pg_rate_limit`: tabla PostgreSQL `UNLOGGED` `rate_limit_hits` + `PostgresRateLimiter` con `pg_advisory_xact_lock` (`HOSTGRID_RATE_LIMIT_BACKEND=memory|postgres`) sin dependencias externas de caché.
- [x] Serialización de migraciones (`pg_advisory_lock` en `server/alembic/env.py`) y bootstrap multi-worker (`pg_advisory_xact_lock` en `server/app/main.py`), más agregación Prometheus multi-worker (`HOSTGRID_METRICS_MULTIPROC_DIR`).
- [x] Entrypoint multi-worker (`HOSTGRID_UVICORN_WORKERS`, `HOSTGRID_RUN_MIGRATIONS`, `--dry-run`), servicio dedicado `worker` (`--profile worker` + `--healthcheck`) en `deploy/docker-compose.yml` y suite de carga concurrente de flota `make qa-perf-fleet` (`20` agentes × `250` paquetes contra 2 workers + PG17).
