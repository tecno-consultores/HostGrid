# 0002. Agente Estático Offline-First, Cadena WORM y Gobernanza Maker-Checker

- **Fecha:** 2026-12-04
- **Estado:** Aceptado

## Contexto
Los servidores Linux productivos auditados por HostGrid operan frecuentemente en redes sin acceso a Internet, DMZ segmentadas o entornos *air-gapped* con distribuciones *legacy* o EOL, donde instalar Python/Node o abrir puertos entrantes representa una superficie de ataque inaceptable.

## Decisión
1. **Agente y Relay estáticos en Go (`CGO_ENABLED=0`, cero dependencias externas):** `hostgrid-agent` (`amd64`, `arm64`, `386`) y `hostgrid-relay` (`amd64`, `arm64`) usan exclusivamente la biblioteca estándar de Go, compilados con `-mod=readonly -trimpath`, operando bajo modelo *pull* saliente sobre TLS 1.3/mTLS.
2. **Cadena de suministro firmada (Ed25519 + SHA-256):** las herramientas portables (Lynis) se firman fuera del Relay; los agentes validan firma y hash antes de desempaquetar en `/opt/hostgrid/tools/`.
3. **Auditoría WORM serializada:** `audit_logs` encadena cada evento mediante `SHA-256(seq_num, prev_record_hash, ...)` serializado en PostgreSQL 17 con `pg_advisory_xact_lock`.
4. **Parcheo gobernado:** toda mutación de paquetes pasa por `REPO_PRECHECK -> DRY_RUN -> Maker-Checker (approver != creator) + Step-Up MFA -> CANARY_WAVE -> Safe Mode / rollback`.
5. **Reproducibilidad de dependencias:** congelar dependencias con `server/uv.lock`, `web/package-lock.json` y `web/.npmrc` (`ignore-scripts=true`).

## Consecuencias
- Compatibilidad verificada desde hosts Linux *legacy* hasta distribuciones actuales sin dependencias de runtime en el agente.
- Trazabilidad forense verificable criptográficamente en `/api/v1/audit/verify` y builds reproducibles en Docker y CI.
