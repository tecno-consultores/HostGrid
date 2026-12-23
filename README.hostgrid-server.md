# HostGrid Server (`hostgrid-server`)

Centralized control plane for **HostGrid** built with Python 3.12 (FastAPI + async SQLAlchemy 2.0 + Alembic) for offline-first Linux security posture auditing, distro-aware CVE analysis (offline OSV/OVAL/Trivy feeds), EOL tracking, drift detection, SHA-256 hash-chained WORM audit logging, governed patching (`Maker-Checker` + Step-Up MFA), MCP server (JSON-RPC 2.0), and HMAC-SHA256 signed alert webhooks.

- **Source code & full documentation:** https://github.com/tecno-consultores/HostGrid
- **License:** GNU General Public License v3.0 (`GPL-3.0-only`)
- **Runtime user:** non-root `hostgrid` (`UID 10001:10001`)
- **Exposed ports:** `8000` (HTTP behind TLS proxy) / `8443` (native TLS 1.3 or mTLS)
- **Available tags:** `0.3.2`, `0.3.1`, `0.3.0`, `0.2.0`, `latest`

---

## Container Security Features

- Multi-stage build on `python:3.12-alpine` with frozen dependencies installed from `server/uv.lock` (`uv sync --frozen --no-dev`).
- Non-root execution (`10001:10001`), compatible with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.
- Automatic Alembic migrations (`0001`–`0008`) serialized via PostgreSQL `pg_advisory_lock` on startup (`HOSTGRID_RUN_MIGRATIONS=true|false`), including WORM immutability trigger `trg_audit_logs_worm_immutable`, cooperative `SKIP LOCKED` `background_jobs`/`webhook_outbox`, and `UNLOGGED` `rate_limit_hits` for multi-worker deployments (`HOSTGRID_RATE_LIMIT_BACKEND=postgres`, `HOSTGRID_UVICORN_WORKERS`, `--profile worker`).
- DISA STIG V6R5 compliance: fail-fast startup in `HOSTGRID_ENV=production` when using SQLite or an empty `HOSTGRID_VAULT_KEYRING_JSON`, minimum 15-character Argon2id passwords, 3-attempt lockout (15m, HTTP `423 Locked`), 15-minute JWT lifetime with sliding `/api/v1/auth/refresh`, AU-2 WORM failure auditing, and optional RFC 5424 Syslog SIEM forwarding (`HOSTGRID_SYSLOG_SIEM_URL`).
- OWASP secure headers (OSHP), strict `extra="forbid"` + Unicode `NFKC` input validation, `defusedxml` anti-XXE OVAL parsing, RFC 6238 TOTP MFA, Step-Up MFA (TOTP or 19-char recovery code), HKDF-SHA256 `hmac_host` bundle verification, and AES-256-GCM Vault keyring with key rotation (`kid`).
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
    image: sinfallas/hostgrid-server:0.3.2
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
| `HOSTGRID_VAULT_KEYRING_JSON` | Yes (prod) | — | JSON keyring map `{"k1":"<BASE64_32B>"}` (mandatory in `HOSTGRID_ENV=production`) |
| `HOSTGRID_JWT_EXPIRE_MINUTES` | No | `15` | Short-lived JWT access token TTL in minutes (DISA STIG V6R5) |
| `HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64` | No | — | Ed25519 Base64 public key (32 bytes) to verify `.bundle` archives |
| `HOSTGRID_BUNDLE_SIGNING_PRIVKEY_B64` | No | — | Optional Ed25519 Base64 private key to sign registered bundles |
| `HOSTGRID_BUNDLES_DIR` | No | `/var/lib/hostgrid/bundles` | Persistent directory for signed portable tool bundles |
| `HOSTGRID_CVE_CACHE_DIR` | No | `/var/lib/hostgrid/cve-cache` | Persistent SHA-256 offline CVE feed cache directory |
| `HOSTGRID_MAX_BUNDLE_SIZE_MB` | No | `25` | Max compressed `.bundle` upload size in MB |
| `HOSTGRID_MAX_BUNDLE_UNCOMPRESSED_MB` | No | `100` | Max uncompressed `.bundle` extraction ceiling (anti-zip-bomb) |
| `HOSTGRID_BOOTSTRAP_ADMIN_USERNAME` | No | — | Initial admin username (clear after first boot) |
| `HOSTGRID_BOOTSTRAP_ADMIN_EMAIL` | No | — | Initial admin email address |
| `HOSTGRID_BOOTSTRAP_ADMIN_PASSWORD` | No | — | Initial admin password (min. 15 chars, DISA STIG V6R5) |
| `HOSTGRID_MAX_FAILED_LOGINS` | No | `3` | Failed login attempts before temporary lockout (`423 Locked`) |
| `HOSTGRID_LOCKOUT_MINUTES` | No | `15` | Account lockout duration in minutes |
| `HOSTGRID_PASSWORD_HISTORY_DEPTH` | No | `5` | Number of previous Argon2id hashes blocked on password rotation |
| `HOSTGRID_AUTH_RATE_LIMIT_PER_MIN` | No | `20` | Sliding-window rate limit (`429` + `Retry-After`) |
| `HOSTGRID_SYSLOG_SIEM_URL` | No | — | Optional RFC 5424 Syslog SIEM sink (`udp://host:514` or `tcp://host:514`) |
| `HOSTGRID_MCP_TOKEN` | No | — | Bearer JWT for authenticated CLI stdio MCP (`python -m app.mcp --stdio`) |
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
