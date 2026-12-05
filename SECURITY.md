# 🔒 Política de Seguridad — HostGrid

## Versiones Soportadas

| Versión | Soportada | Estado |
| :--- | :---: | :--- |
| `0.2.x` | ✅ Sí | Rama activa (`main`) |
| `0.1.x` | ⚠️ Seguridad | Mantenimiento previo |

## Controles de Seguridad Implementados (DISA STIG V6R5 / OWASP v4.2 / QA-11X)

- **Transporte y Criptografía:** TLS 1.3 obligatorio en Agente y Relay DMZ (fail-closed entrante, `--allow-insecure-http` solo loopback), soporte mTLS bidireccional, firma **Ed25519 + SHA-256** sobre bundles portables, derivación **HKDF-SHA256** para firmas `.bundle` `hmac_host`, y **Vault AES-256-GCM** con keyring rotativo (`kid`), binding AAD, zeroización en memoria (`ephemeral_secret_buffer`) y arranque fail-fast en `HOSTGRID_ENV=production` si falta `HOSTGRID_VAULT_KEYRING_JSON` o se intenta usar SQLite.
- **Identidad y Control de Acceso (DISA STIG V6R5):** contraseñas Argon2id de mínimo `15` caracteres verificadas en tiempo constante, historial de contraseñas (`HOSTGRID_PASSWORD_HISTORY_DEPTH=5`), bloqueo automático tras `3` intentos fallidos durante `15` minutos (`423 Locked`), JWT de vida corta (`15` min) con renovación deslizante (`POST /api/v1/auth/refresh`) y cierre por inactividad de 15 min en UI, **MFA TOTP RFC 6238** con QR offline, anti-replay, regeneración de códigos de recuperación y **Step-Up MFA** (`X-HostGrid-StepUp-Code`, TOTP o recuperación de 19 chars), revocación persistente de JWT (`revoked_tokens`, `token_version`) y RBAC en capa de servicios (`ActorContext`) para REST y MCP.
- **Validación, Anti-XXE y Anti-SSRF:** DTOs estrictos `StrictBaseModel` (`extra="forbid"`, normalización Unicode `NFKC` y rechazo de caracteres de control), parser OVAL con `defusedxml`, límites anti-zip-bomb y anti-zip-slip en `.bundle`, guardia anti-SSRF con resolución DNS en webhooks salientes HMAC-SHA256 y cabeceras HTTP OWASP (OSHP) en FastAPI y Nginx.
- **Auditoría WORM, Syslog RFC 5424 e Integridad de Cadena de Suministro:** bitácora **WORM** encadenada por SHA-256 serializada con `pg_advisory_xact_lock`, protegida a nivel de motor por trigger PostgreSQL `trg_audit_logs_worm_immutable` (`BEFORE UPDATE OR DELETE`), registro `AU-2` de eventos de fallo, reenvío opcional RFC 5424 (`HOSTGRID_SYSLOG_SIEM_URL` + `deploy/docker-compose.syslog.yml`), SBOM **CycloneDX 1.5** exacto desde lockfiles firmado Ed25519 (`make sbom`), escaneo Trivy con `0` hallazgos `HIGH`/`CRITICAL`, `web/.npmrc` con `ignore-scripts=true` y contenedores no-root `read_only` con `cap_drop: [ALL]`.
- **Gobernanza de Desarrollo:** cero secretos en repositorio (`SEC-10`, `scripts/verificar-secretos.sh`), ejecución aislada en Docker efímero (`Rule Zero`) y compuerta local `certify_11x_gate` antes de cada commit (`QA-GIT-GATE-01`).

## Reporte de Vulnerabilidades

Si identificas una vulnerabilidad de seguridad en HostGrid, **no abras un issue público**. Repórtala de forma privada al equipo responsable (`@tecno-consultores` / `soporte@tecnoconsultores.net`) incluyendo:
1. Descripción detallada y componente afectado (`server/`, `agent/`, `relay/`, `web/` o `deploy/`).
2. Pasos reproducibles mínimos o prueba de concepto controlada.
3. Impacto estimado y mitigación sugerida si existe.
