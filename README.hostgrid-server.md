# HostGrid Server (`hostgrid-server`)

Centralized control plane for **HostGrid** built with Python 3.12 (FastAPI + async SQLAlchemy 2.0 + Alembic) for offline-first Linux security posture auditing, distro-aware CVE analysis (offline OSV/OVAL/Trivy feeds), EOL tracking, drift detection, SHA-256 hash-chained WORM audit logging, governed patching (`Maker-Checker` + Step-Up MFA), MCP server (JSON-RPC 2.0), and HMAC-SHA256 signed alert webhooks.

- **Source code & full documentation:** https://github.com/tecno-consultores/HostGrid
- **License:** GNU General Public License v3.0 (`GPL-3.0`)
- **Runtime user:** non-root `hostgrid` (`UID 10001:10001`)
- **Exposed ports:** `8000` (HTTP behind TLS proxy) / `8443` (native TLS 1.3 or mTLS)
- **Available tags:** `0.1.0`, `latest`

---

## Container Security Features

- Multi-stage build on `python:3.12-slim` with frozen dependencies installed from `server/uv.lock` (`uv sync --frozen --no-dev`).
- Non-root execution (`10001:10001`), compatible with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.
- Automatic Alembic migrations (`0001`–`0005`) executed on startup (`alembic upgrade head`).
- OWASP secure headers (OSHP), strict `extra="forbid"` + Unicode `NFKC` input validation, `defusedxml` anti-XXE OVAL parsing, Argon2id password hashing, RFC 6238 TOTP MFA, Step-Up MFA, and AES-256-GCM Vault keyring with key rotation (`kid`).
- `/docs` and `/openapi.json` are automatically disabled when `HOSTGRID_ENV=production`.

---

## Quick Start with Docker Compose

```yaml
services:
  db:
    image: postgres:17-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: hostgrid
      POSTGRES_USER: hostgrid
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD}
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
    image: <your-namespace>/hostgrid-server:0.1.0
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
      HOSTGRID_JWT_SECRET: ${HOSTGRID_JWT_SECRET:?Set HOSTGRID_JWT_SECRET}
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

## Key Environment Variables

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `DATABASE_URL` | Yes | — | PostgreSQL 17 connection URI (`postgresql+asyncpg://...`) |
| `HOSTGRID_JWT_SECRET` | Yes | — | Random secret >= 32 bytes (`openssl rand -hex 32`) |
| `HOSTGRID_ENV` | No | `production` | Runtime environment (`production` disables `/docs` and stack traces) |
| `HOSTGRID_SERVER_PORT` | No | `8000` (`8443` with TLS) | Uvicorn listen port |
| `HOSTGRID_CORS_ORIGINS` | No | `http://127.0.0.1:8080` | Comma-separated allowed CORS origins |
| `HOSTGRID_VAULT_ACTIVE_KID` | No | `k1` | Active key ID for AES-256-GCM Vault encryption |
| `HOSTGRID_VAULT_KEYRING_JSON` | No | *(HKDF-derived)* | JSON keyring map `{"k1":"<BASE64_32B>"}` for key rotation |
| `HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64` | No | — | Ed25519 Base64 public key (32 bytes) to verify `.bundle` archives |
| `HOSTGRID_BUNDLE_SIGNING_PRIVKEY_B64` | No | — | Optional Ed25519 Base64 private key to sign registered bundles |
| `HOSTGRID_BOOTSTRAP_ADMIN_USERNAME` | No | — | Initial admin username (clear after first boot) |
| `HOSTGRID_BOOTSTRAP_ADMIN_EMAIL` | No | — | Initial admin email address |
| `HOSTGRID_BOOTSTRAP_ADMIN_PASSWORD` | No | — | Initial admin password (min. 12 chars) |
| `HOSTGRID_MAX_FAILED_LOGINS` | No | `5` | Failed login attempts before temporary lockout |
| `HOSTGRID_LOCKOUT_MINUTES` | No | `15` | Account lockout duration in minutes |
| `HOSTGRID_PASSWORD_HISTORY_DEPTH` | No | `5` | Number of previous Argon2id hashes blocked on password rotation |
| `HOSTGRID_AUTH_RATE_LIMIT_PER_MIN` | No | `20` | Sliding-window rate limit (`429` + `Retry-After`) |
| `HOSTGRID_METRICS_TOKEN` | No | — | Bearer token for `GET /metrics` (returns `404` when empty) |
| `HOSTGRID_TLS_CERTFILE` / `KEYFILE` / `CA_CERTS` | No | — | PEM certificates for native TLS 1.3 and mTLS (`--ssl-cert-reqs 2`) |
| `HOSTGRID_HEALTH_URL` / `CA` / `CLIENT_CERT` / `KEY` | No | — | TLS/mTLS parameters for `python3 -m app.healthcheck` |

---

## Persistent Volumes

- `/var/lib/hostgrid/bundles`: Ed25519-signed portable tool bundles (e.g., portable Lynis).
- `/var/lib/hostgrid/cve-cache`: Local offline CVE feed cache.
- `/etc/hostgrid/certs` *(optional, `:ro`)*: TLS 1.3 / mTLS certificates.

## Healthcheck & Observability

- **Built-in healthcheck:** `python3 -m app.healthcheck` (checks `GET /healthz`).
- **Prometheus 0.0.4 metrics:** `GET /metrics` (with `Authorization: Bearer <HOSTGRID_METRICS_TOKEN>`) and `GET /api/v1/ops/metrics` (authenticated console users).
- **WORM integrity verification:** `GET /api/v1/audit/verify` validates the entire SHA-256 hash chain.
