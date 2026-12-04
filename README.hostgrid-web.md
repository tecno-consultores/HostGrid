# HostGrid Web (`hostgrid-web`)

Operations web console for **HostGrid** (React + TypeScript + Vite + Tailwind CSS, WCAG 2.1 AA compliant) packaged on hardened `nginx:1.27-alpine` with OWASP secure headers (OSHP), authentication/enrollment rate limiting, and HTTP or HTTPS/TLS 1.3 (optional mTLS) reverse proxying to `hostgrid-server`.

- **Source code & full documentation:** https://github.com/tecno-consultores/HostGrid
- **License:** GNU General Public License v3.0 (`GPL-3.0`)
- **Runtime user:** non-root `nginx` (`UID 101:101`)
- **Exposed port:** `8080`
- **Available tags:** `0.1.0`, `latest`

---

## Container Security Features

- Multi-stage build (`node:22-alpine` -> `nginx:1.27-alpine`) using `npm ci --ignore-scripts` and `web/.npmrc` (`ignore-scripts=true`).
- Non-root execution (`101:101`), `server_tokens off`, compatible with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.
- Strict SPA security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `Content-Security-Policy`.
- Nginx `limit_req_zone` (`429 Too Many Requests`) protecting `/api/v1/auth/login`, `/api/v1/auth/mfa/verify`, and `/api/v1/enrollments/register`.
- HTTPS upstream proxy pinned to `proxy_ssl_protocols TLSv1.3;` with optional CA verification and mTLS client certificate authentication.

---

## Console Modules

- **Fleet & Host Detail (`/`, `/hosts/:hostId`):** executive and technical views, Capability Probe, SBOM packages, Lynis score trend, snapshot drift diffing, and report exports (`JSON`, `SARIF 2.1.0`, `Markdown`, `HTML`).
- **CVEs & Offline EOL Catalog (`/cves`):** fleet-wide reverse CVE/package search, offline OSV/Trivy/OVAL feed imports, and EOL catalog management.
- **Air-Gapped Import (`/import`):** validated `.bundle` archive uploads and agentless POSIX JSON ingestion.
- **Patching Governance (`/governance`):** `PatchPlan` lifecycle, repository prechecks, `Dry-Run`, `Maker-Checker` approval with Step-Up MFA, canary waves, `Safe Mode`, and WORM SHA-256 chain verifier.
- **Operations, RBAC & Telemetry (`/operations`):** one-time enrollment tokens, signed tool bundle registration, RBAC user management, AES-256-GCM Vault rotation, HMAC-SHA256 alert webhooks, delivery history, and Prometheus metrics viewer.

---

## Quick Start with Docker Compose

```yaml
services:
  web:
    image: <your-namespace>/hostgrid-web:0.1.0
    restart: unless-stopped
    read_only: true
    tmpfs:
      - /tmp:size=32M,noexec,nosuid,nodev
      - /var/cache/nginx:size=32M,noexec,nosuid,nodev
      - /var/run:size=16M,noexec,nosuid,nodev
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    environment:
      HOSTGRID_WEB_UPSTREAM_URL: http://server:8000
    ports:
      - "127.0.0.1:8080:8080"
    healthcheck:
      test: ["CMD-SHELL", "wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1"]
      interval: 15s
      timeout: 5s
      retries: 5
```

### Example with HTTPS / mTLS Upstream (`server:8443`)

```yaml
    environment:
      HOSTGRID_WEB_UPSTREAM_URL: https://server:8443
      HOSTGRID_WEB_UPSTREAM_CA: /etc/hostgrid/certs/ca.pem
      HOSTGRID_WEB_UPSTREAM_CLIENT_CERT: /etc/hostgrid/certs/client.crt
      HOSTGRID_WEB_UPSTREAM_CLIENT_KEY: /etc/hostgrid/certs/client.key
    volumes:
      - ./certs/web:/etc/hostgrid/certs:ro
```

---

## Environment Variables

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `HOSTGRID_WEB_UPSTREAM_URL` | No | `http://server:8000` | Control Plane base URL (`http://` or `https://`) |
| `HOSTGRID_WEB_UPSTREAM_CA` | No | — | Path to trusted CA PEM (requires `https://` upstream) |
| `HOSTGRID_WEB_UPSTREAM_CLIENT_CERT` | No | — | Client certificate PEM for mTLS to `hostgrid-server` |
| `HOSTGRID_WEB_UPSTREAM_CLIENT_KEY` | No | — | Client private key PEM for mTLS to `hostgrid-server` |

## Healthcheck

- Proxied `GET http://127.0.0.1:8080/healthz` forwarded to the Control Plane.
- Maximum upload payload size configured for air-gapped and tool bundles: `client_max_body_size 55m`.
