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
