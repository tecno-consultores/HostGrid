# HostGrid Server (`hostgrid-server`)

Centralized control plane for **HostGrid** built with Python 3.12 (FastAPI + async SQLAlchemy 2.0 + Alembic) for offline-first Linux security posture auditing, distro-aware CVE analysis (offline OSV/OVAL/Trivy feeds), EOL tracking, drift detection, HMAC-SHA256 hash-chained WORM audit logging, governed patching (`Maker-Checker` + Step-Up MFA), MCP server (JSON-RPC 2.0), and HMAC-SHA256 signed alert webhooks.

- **Source code & full documentation:** https://github.com/tecno-consultores/HostGrid
- **License:** GNU General Public License v3.0 (`GPL-3.0-only`)
- **Runtime user:** non-root `hostgrid` (`UID 10001:10001`)
- **Exposed ports:** `8000` (HTTP behind TLS proxy) / `8443` (native TLS 1.3 or mTLS)
- **Available tags:** `0.3.3`, `0.3.2`, `0.3.1`, `0.3.0`, `0.2.0`, `latest`

---

## Container Security Features

- Multi-stage build on `python:3.12-alpine` with frozen dependencies installed from `server/uv.lock` (`uv sync --frozen --no-dev`).
- Non-root execution (`10001:10001`), compatible with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.
- One-shot `db-migrate` bootstrap applying Alembic migrations (`0001`–`0009`, serialized via PostgreSQL `pg_advisory_lock`) and provisioning the least-privilege runtime role `hostgrid_app` (`NOSUPERUSER NOBYPASSRLS`, `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs`) used by `server` and standalone `worker` (`--profile worker`), alongside WORM immutability trigger `trg_audit_logs_worm_immutable`, cooperative `SKIP LOCKED` `background_jobs`/`webhook_outbox`, and PostgreSQL `UNLOGGED` `rate_limit_hits` for multi-worker deployments (`HOSTGRID_RATE_LIMIT_BACKEND=postgres`, `HOSTGRID_UVICORN_WORKERS`, fail-closed when `workers > 1` with `memory` backend).
- DISA STIG V6R5 & Ola 0 compliance: fail-fast startup in `HOSTGRID_ENV=production` when using SQLite, empty `HOSTGRID_VAULT_KEYRING_JSON`, or missing `HOSTGRID_AUDIT_HMAC_KEY` (`>= 32` chars for HMAC-SHA256 WORM chaining); minimum 15-character Argon2id passwords; 3-attempt lockout (15m, HTTP `423 Locked`); 15-minute JWT lifetime with sliding `/api/v1/auth/refresh` capped by absolute session TTL (`HOSTGRID_SESSION_MAX_LIFETIME_MINUTES`); rightmost untrusted `X-Forwarded-For` proxy resolution (`HOSTGRID_TRUST_PROXY_HEADERS` + `HOSTGRID_TRUSTED_PROXY_CIDRS`); AU-2 WORM failure auditing; and optional post-commit RFC 5424/5425 Syslog SIEM forwarding (`HOSTGRID_SYSLOG_SIEM_URL` over `udp://`, `tcp://`, or `tls://`).
- OWASP secure headers (OSHP), strict `extra="forbid"` + Unicode `NFKC` input validation, `defusedxml` anti-XXE OVAL parsing, Ed25519 fail-closed tool bundle verification + streaming tar-bomb protection (`MAX_TAR_MEMBERS=2000`), pinned-IP anti-SSRF webhook guard (`not addr.is_global` + IPv4-mapped IPv6 unwrapping), RFC 6238 TOTP MFA, Step-Up MFA (TOTP or 19-char recovery code), HKDF-SHA256 `hmac_host` bundle verification, and AES-256-GCM Vault keyring with key rotation (`kid`).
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
      test: ["CMD-SHELL", "pg_isready -h 127.0.0.1 -U hostgrid -d hostgrid"]
      interval: 10s
      timeout: 5s
      retries: 5

  db-migrate:
    image: sinfallas/hostgrid-server:0.3.3
    restart: "no"
    user: "10001:10001"
    read_only: true
    tmpfs:
      - /tmp:size=64M,noexec,nosuid,nodev
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    command:
      - /bin/sh
      - -eu
      - -c
      - "alembic upgrade head && python3 -m app.db.role_bootstrap"
    environment:
      DATABASE_URL: postgresql+asyncpg://hostgrid:${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD}@db:5432/hostgrid
      HOSTGRID_APP_DB_USER: ${HOSTGRID_APP_DB_USER:-hostgrid_app}
      HOSTGRID_APP_DB_PASSWORD: ${HOSTGRID_APP_DB_PASSWORD:?Set HOSTGRID_APP_DB_PASSWORD}
    depends_on:
      db:
        condition: service_healthy
    networks:
      - hostgrid_internal

  server:
    image: sinfallas/hostgrid-server:0.3.3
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
      HOSTGRID_AUDIT_HMAC_KEY: ${HOSTGRID_AUDIT_HMAC_KEY:?Set HOSTGRID_AUDIT_HMAC_KEY}
      HOSTGRID_VAULT_ACTIVE_KID: k1
      HOSTGRID_VAULT_KEYRING_JSON: ${HOSTGRID_VAULT_KEYRING_JSON:?Set HOSTGRID_VAULT_KEYRING_JSON}
      DATABASE_URL: postgresql+asyncpg://${HOSTGRID_APP_DB_USER:-hostgrid_app}:${HOSTGRID_APP_DB_PASSWORD:?Set HOSTGRID_APP_DB_PASSWORD}@db:5432/hostgrid
      HOSTGRID_RUN_MIGRATIONS: "false"
      HOSTGRID_RATE_LIMIT_BACKEND: postgres
      HOSTGRID_CORS_ORIGINS: http://127.0.0.1:8080
    volumes:
      - hostgrid_bundles:/var/lib/hostgrid/bundles
      - hostgrid_cve_cache:/var/lib/hostgrid/cve-cache
    ports:
      - "127.0.0.1:8000:8000"
    depends_on:
      db:
        condition: service_healthy
      db-migrate:
        condition: service_completed_successfully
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
| `DATABASE_URL` | Yes | `sqlite+aiosqlite:///./hostgrid.db` | PostgreSQL 17 connection URI (`postgresql+asyncpg://...`; PostgreSQL mandatory in `production`) |
| `HOSTGRID_APP_DB_USER` | No | `hostgrid_app` | Least-privilege PostgreSQL runtime role (`NOSUPERUSER NOBYPASSRLS`) provisioned by `db-migrate` |
| `HOSTGRID_APP_DB_PASSWORD` | Yes (`db-migrate`) | — | Password (`>= 16` chars; recommended `openssl rand -hex 32`) for `hostgrid_app` |
| `HOSTGRID_JWT_SECRET` | Yes | — | Random secret >= 32 bytes (`openssl rand -hex 32`) |
| `HOSTGRID_AUDIT_HMAC_KEY` | Yes (prod) | — | Secret key `>= 32` chars (`openssl rand -hex 32`) for HMAC-SHA256 WORM chaining (mandatory in `production`) |
| `HOSTGRID_ENV` | No | `development` | Runtime environment (`development`, `testing`, `production`; `production` disables `/docs`, stack traces, and SQLite; `deploy/docker-compose.yml` defaults to `production`) |
| `HOSTGRID_SERVER_PORT` | No | `8000` (`8443` with TLS) | Uvicorn listen port |
| `HOSTGRID_UVICORN_WORKERS` | No | `1` | Uvicorn worker processes (`1..64`); `> 1` disables embedded worker (`--profile worker`) and fails closed unless `HOSTGRID_RATE_LIMIT_BACKEND=postgres` |
| `HOSTGRID_RUN_MIGRATIONS` | No | `true` (`false` in Compose) | Run `alembic upgrade head` in container entrypoint (`false` when using one-shot `db-migrate`) |
| `HOSTGRID_CORS_ORIGINS` | No | `http://127.0.0.1:8080,http://localhost:5173` | Comma-separated allowed CORS origins (wildcard `*` forbidden) |
| `HOSTGRID_VAULT_ACTIVE_KID` | No | `k1` | Active key ID for AES-256-GCM Vault encryption |
| `HOSTGRID_VAULT_KEYRING_JSON` | Yes (prod) | — | JSON keyring map `{"k1":"<BASE64_32B>"}` (mandatory in `HOSTGRID_ENV=production`) |
| `HOSTGRID_JWT_EXPIRE_MINUTES` | No | `15` | Short-lived JWT access token TTL in minutes (DISA STIG V6R5) |
| `HOSTGRID_SESSION_MAX_LIFETIME_MINUTES` | No | `480` | Absolute session lifetime (`sat` claim ceiling) capping sliding JWT refreshes (`15..1440`) |
| `HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64` | No | — | Ed25519 Base64 public key (32 bytes) to verify `.bundle` archives and `tool_bundles` (fail-closed `422` if `signature_b64` supplied without pubkey) |
| `HOSTGRID_BUNDLE_SIGNING_PRIVKEY_B64` | No | — | Optional Ed25519 Base64 private key to sign registered bundles |
| `HOSTGRID_BUNDLES_DIR` | No | `/var/lib/hostgrid/bundles` | Persistent directory for signed portable tool bundles |
| `HOSTGRID_CVE_CACHE_DIR` | No | `/var/lib/hostgrid/cve-cache` | Persistent SHA-256 offline CVE feed cache directory |
| `HOSTGRID_MAX_BUNDLE_SIZE_MB` | No | `25` | Max compressed `.bundle` upload size in MB |
| `HOSTGRID_MAX_BUNDLE_UNCOMPRESSED_MB` | No | `100` | Max uncompressed `.bundle` / `tool_bundle` extraction ceiling (anti-zip-bomb; `MAX_TAR_MEMBERS=2000`) |
| `HOSTGRID_BOOTSTRAP_ADMIN_USERNAME` | No | — | Initial admin username (clear after first boot) |
| `HOSTGRID_BOOTSTRAP_ADMIN_EMAIL` | No | — | Initial admin email address |
| `HOSTGRID_BOOTSTRAP_ADMIN_PASSWORD` | No | — | Initial admin password (min. 15 chars, DISA STIG V6R5) |
| `HOSTGRID_MAX_FAILED_LOGINS` | No | `3` | Failed login attempts before temporary lockout (`423 Locked`) |
| `HOSTGRID_LOCKOUT_MINUTES` | No | `15` | Account lockout duration in minutes |
| `HOSTGRID_PASSWORD_HISTORY_DEPTH` | No | `5` | Number of previous Argon2id hashes blocked on password rotation |
| `HOSTGRID_AUTH_RATE_LIMIT_PER_MIN` | No | `20` | Sliding-window rate limit (`429` + `Retry-After`) |
| `HOSTGRID_RATE_LIMIT_BACKEND` | No | `memory` (`postgres` in Compose) | Sliding-window backend: `memory` (single worker) or PostgreSQL 17 `UNLOGGED` `postgres` (mandatory for multi-worker) |
| `HOSTGRID_TRUST_PROXY_HEADERS` | No | `false` | Honor `X-Forwarded-For` / `X-Forwarded-Proto` exclusively from peers inside `HOSTGRID_TRUSTED_PROXY_CIDRS` |
| `HOSTGRID_TRUSTED_PROXY_CIDRS` | No | — | Comma-separated trusted proxy CIDRs for rightmost untrusted `X-Forwarded-For` hop extraction |
| `HOSTGRID_SYSLOG_SIEM_URL` | No | — | Optional post-commit RFC 5424/5425 Syslog SIEM sink (`udp://host:514`, `tcp://host:514`, or `tls://host:6514`) |
| `HOSTGRID_SYSLOG_CA_CERT` | No | — | Optional CA PEM path for validating `tls://` RFC 5425 Syslog SIEM server certificates |
| `HOSTGRID_ENABLE_EMBEDDED_WORKER` | No | `true` | Run embedded background worker in server lifespan (`false` when running dedicated `--profile worker` or when `HOSTGRID_UVICORN_WORKERS > 1`) |
| `HOSTGRID_WORKER_POLL_INTERVAL_SEC` | No | `5.0` | Worker poll interval in seconds for `background_jobs` and `webhook_outbox` (`0.2..300.0`) |
| `HOSTGRID_AUTO_PRUNE_INTERVAL_MINUTES` | No | `360` | Interval in minutes between scheduled `ops.retention_prune` background jobs (`15..10080`) |
| `HOSTGRID_SNAPSHOT_RETENTION_DAYS` | No | `90` | Retention window in days for historical snapshots (`7..3650`) |
| `HOSTGRID_MIN_SNAPSHOTS_PER_HOST` | No | `5` | Minimum recent snapshots preserved per host during retention pruning (`2..500`) |
| `HOSTGRID_ALERT_DELIVERY_RETENTION_DAYS` | No | `90` | Retention window in days for `alert_deliveries` receipts (`7..3650`) |
| `HOSTGRID_IDEMPOTENCY_RETENTION_DAYS` | No | `7` | Retention window in days for `idempotency_records` (`1..365`) |
| `HOSTGRID_WEBHOOK_TIMEOUT_SEC` | No | `5.0` | Outbound HTTP timeout in seconds for HMAC-SHA256 alert webhooks (`0.5..60.0`) |
| `HOSTGRID_ALLOW_PRIVATE_WEBHOOKS` | No | `false` | Permit webhook targets resolving to private/non-global IPs (disabled by default for anti-SSRF defense) |
| `HOSTGRID_ALLOW_INSECURE_WEBHOOKS` | No | `false` | Permit plain `http://` webhook target URLs instead of mandatory `https://` (dev/testing only) |
| `HOSTGRID_MCP_TOKEN` | No | — | Bearer JWT for authenticated CLI stdio MCP (`python -m app.mcp --stdio`) |
| `HOSTGRID_METRICS_TOKEN` | No | — | Bearer token for `GET /metrics` (returns `404` when empty) |
| `HOSTGRID_METRICS_MULTIPROC_DIR` | No | — | Shared directory for multi-worker Prometheus metric aggregation (auto `/tmp/hostgrid-metrics` when `HOSTGRID_UVICORN_WORKERS > 1`) |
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
- **WORM integrity verification:** `GET /api/v1/audit/verify` validates the entire HMAC-SHA256 hash chain (enforced by PostgreSQL trigger `trg_audit_logs_worm_immutable` and `hostgrid_app` `REVOKE`).
