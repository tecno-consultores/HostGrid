# 🔒 Política de Seguridad — HostGrid

## Versiones Soportadas

| Versión | Soportada | Estado |
| :--- | :---: | :--- |
| `0.1.x` | ✅ Sí | Rama activa (`main`) |

## Controles de Seguridad Implementados (DISA STIG V6R5 / OWASP v4.2 / QA-11X)

- **Transporte y Criptografía:** TLS 1.3 obligatorio en Agente y Relay DMZ, soporte mTLS bidireccional, firma **Ed25519 + SHA-256** sobre bundles portables, y **Vault AES-256-GCM** con keyring rotativo (`kid`), binding AAD y zeroización en memoria (`ephemeral_secret_buffer`).
- **Identidad y Control de Acceso:** contraseñas Argon2id verificadas en tiempo constante, historial de contraseñas (`HOSTGRID_PASSWORD_HISTORY_DEPTH=5`), bloqueo por fuerza bruta configurable, **MFA TOTP RFC 6238** con protección anti-replay y **Step-Up MFA** (`X-HostGrid-StepUp-Code`) en aprobaciones/ejecución de parcheo y rotación Vault, revocación persistente de JWT (`revoked_tokens`, `token_version`) y RBAC evaluado en capa de servicios (`ActorContext`) tanto para REST como MCP.
- **Validación, Anti-XXE y Anti-SSRF:** DTOs estrictos `StrictBaseModel` (`extra="forbid"`, normalización Unicode `NFKC` y rechazo de caracteres de control), parser OVAL con `defusedxml`, límites anti-zip-bomb y anti-zip-slip en `.bundle`, guardia anti-SSRF en webhooks salientes HMAC-SHA256 y cabeceras HTTP OWASP (OSHP) en FastAPI y Nginx.
- **Auditoría e Integridad de Cadena de Suministro:** bitácora **WORM** encadenada por SHA-256 serializada con `pg_advisory_xact_lock`, SBOM **CycloneDX 1.5** firmado Ed25519 (`make sbom`), escaneo Trivy con `0` hallazgos `HIGH`/`CRITICAL`, `web/.npmrc` con `ignore-scripts=true`, lockfiles congelados (`server/uv.lock`, `web/package-lock.json`) y contenedores no-root `read_only` con `cap_drop: [ALL]`.
- **Gobernanza de Desarrollo:** cero secretos en repositorio (`SEC-10`, `scripts/verificar-secretos.sh`), ejecución aislada en Docker efímero (`Rule Zero`) y compuerta local `certify_11x_gate` antes de cada commit (`QA-GIT-GATE-01`).

## Reporte de Vulnerabilidades

Si identificas una vulnerabilidad de seguridad en HostGrid, **no abras un issue público**. Repórtala de forma privada al equipo responsable (`@tecno-consultores` / `soporte@tecnoconsultores.net`) incluyendo:
1. Descripción detallada y componente afectado (`server/`, `agent/`, `relay/`, `web/` o `deploy/`).
2. Pasos reproducibles mínimos o prueba de concepto controlada.
3. Impacto estimado y mitigación sugerida si existe.
