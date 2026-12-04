# HostGrid Server (`hostgrid-server`)

Plano de control centralizado de **HostGrid** en Python 3.12 (FastAPI + SQLAlchemy 2.0 asíncrono + Alembic) para auditoría de postura de seguridad *offline-first*, análisis distro-aware de CVEs (OSV/OVAL/Trivy offline), catálogo EOL, detección de *drift*, bitácora WORM encadenada por SHA-256, parcheo gobernado (`Maker-Checker` + Step-Up MFA), servidor MCP (JSON-RPC 2.0) y alertas firmadas HMAC-SHA256.

- **Código fuente y documentación completa:** https://github.com/tecno-consultores/HostGrid
- **Licencia:** GNU General Public License v3.0 (`GPL-3.0`)
- **Usuario de ejecución:** no-root `hostgrid` (`UID 10001:10001`)
- **Puertos expuestos:** `8000` (HTTP detrás de proxy TLS) / `8443` (TLS 1.3 o mTLS nativo)
- **Etiquetas disponibles:** `0.1.0`, `latest`

---

## Características de seguridad de la imagen

- Build multi-stage sobre `python:3.12-slim` con dependencias congeladas desde `server/uv.lock` (`uv sync --frozen --no-dev`).
- Ejecución no-root (`10001:10001`), compatible con `read_only: true`, `cap_drop: [ALL]` y `no-new-privileges:true`.
- Migraciones Alembic (`0001`–`0005`) aplicadas automáticamente al arrancar (`alembic upgrade head`).
- Cabeceras OWASP (OSHP), validación estricta `extra="forbid"` + Unicode `NFKC`, parser OVAL con `defusedxml`, contraseñas Argon2id, MFA TOTP RFC 6238, Step-Up MFA y Vault AES-256-GCM con rotación de claves (`kid`).
- `/docs` y `/openapi.json` deshabilitados automáticamente cuando `HOSTGRID_ENV=production`.

---

## Inicio rápido con Docker Compose

```yaml
services:
  db:
    image: postgres:17-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: hostgrid
      POSTGRES_USER: hostgrid
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?Definir POSTGRES_PASSWORD}
    volumes:
      - hostgrid_pgdata:/var/lib/postgresql/data
    networks:
      - hostgrid_internal
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U hostgrid -d hostgrid"]
      interval: 10s
      timeout: 5s
      retries: 5

  server:
    image: <tu-namespace>/hostgrid-server:0.1.0
    restart: unless-stopped
    read_only: true
    tmpfs:
      - /tmp:size=128M,noexec,nosuid,nodev
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    environment:
      HOSTGRID_ENV: production
      HOSTGRID_JWT_SECRET: ${HOSTGRID_JWT_SECRET:?Definir HOSTGRID_JWT_SECRET}
      DATABASE_URL: postgresql+asyncpg://hostgrid:${POSTGRES_PASSWORD}@db:5432/hostgrid
      HOSTGRID_CORS_ORIGINS: http://127.0.0.1:8080
    volumes:
      - hostgrid_bundles:/var/lib/hostgrid/bundles
      - hostgrid_cve_cache:/var/lib/hostgrid/cve-cache
    ports:
      - "127.0.0.1:8000:8000"
    depends_on:
      db:
        condition: service_healthy
    networks:
      - hostgrid_internal
      - hostgrid_edge
    healthcheck:
      test: ["CMD", "python3", "-m", "app.healthcheck"]
      interval: 15s
      timeout: 5s
      retries: 5

networks:
  hostgrid_internal:
    internal: true
  hostgrid_edge:

volumes:
  hostgrid_pgdata:
  hostgrid_bundles:
  hostgrid_cve_cache:
```

---

## Variables de entorno principales

| Variable | Requerida | Valor por defecto | Descripción |
| :--- | :---: | :--- | :--- |
| `DATABASE_URL` | Sí | — | URI PostgreSQL 17 (`postgresql+asyncpg://...`) |
| `HOSTGRID_JWT_SECRET` | Sí | — | Secreto aleatorio mínimo 32 bytes (`openssl rand -hex 32`) |
| `HOSTGRID_ENV` | No | `production` | Entorno (`production` desactiva `/docs` y errores detallados) |
| `HOSTGRID_SERVER_PORT` | No | `8000` (`8443` con TLS) | Puerto de escucha de Uvicorn |
| `HOSTGRID_CORS_ORIGINS` | No | `http://127.0.0.1:8080` | Lista separada por comas de orígenes permitidos |
| `HOSTGRID_VAULT_ACTIVE_KID` | No | `k1` | Identificador de clave activa para Vault AES-256-GCM |
| `HOSTGRID_VAULT_KEYRING_JSON` | No | *(derivado HKDF)* | Mapa JSON `{"k1":"<BASE64_32B>"}` para rotación de claves |
| `HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64` | No | — | Clave pública Ed25519 Base64 (32 bytes) para verificar `.bundle` |
| `HOSTGRID_BUNDLE_SIGNING_PRIVKEY_B64` | No | — | Clave privada Ed25519 Base64 (opcional, firma bundles registrados) |
| `HOSTGRID_BOOTSTRAP_ADMIN_USERNAME` | No | — | Usuario admin inicial (limpiar tras el primer arranque) |
| `HOSTGRID_BOOTSTRAP_ADMIN_EMAIL` | No | — | Correo del admin inicial |
| `HOSTGRID_BOOTSTRAP_ADMIN_PASSWORD` | No | — | Contraseña del admin inicial (mín. 12 caracteres) |
| `HOSTGRID_MAX_FAILED_LOGINS` | No | `5` | Intentos fallidos antes de bloqueo temporal |
| `HOSTGRID_LOCKOUT_MINUTES` | No | `15` | Duración del bloqueo de cuenta en minutos |
| `HOSTGRID_PASSWORD_HISTORY_DEPTH` | No | `5` | Cantidad de hashes Argon2id previos prohibidos al rotar clave |
| `HOSTGRID_AUTH_RATE_LIMIT_PER_MIN` | No | `20` | Límite por ventana deslizante (`429` + `Retry-After`) |
| `HOSTGRID_METRICS_TOKEN` | No | — | Token Bearer para `GET /metrics` (devuelve `404` si vacío) |
| `HOSTGRID_TLS_CERTFILE` / `KEYFILE` / `CA_CERTS` | No | — | Certificados PEM para TLS 1.3 nativo y mTLS (`--ssl-cert-reqs 2`) |
| `HOSTGRID_HEALTH_URL` / `CA` / `CLIENT_CERT` / `KEY` | No | — | Parámetros del healthcheck `python3 -m app.healthcheck` bajo TLS/mTLS |

---

## Volúmenes persistentes

- `/var/lib/hostgrid/bundles`: almacén de tool bundles firmados Ed25519 (ej. Lynis portable).
- `/var/lib/hostgrid/cve-cache`: caché local de feeds CVE offline.
- `/etc/hostgrid/certs` *(opcional, `:ro`)*: certificados TLS 1.3 / mTLS.

## Healthcheck y observabilidad

- **Healthcheck integrado:** `python3 -m app.healthcheck` (verifica `GET /healthz`).
- **Métricas Prometheus 0.0.4:** `GET /metrics` (con `Authorization: Bearer <HOSTGRID_METRICS_TOKEN>`) y `GET /api/v1/ops/metrics` (usuarios autenticados).
- **Auditoría WORM:** `GET /api/v1/audit/verify` valida la cadena SHA-256 completa.
