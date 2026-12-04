# HostGrid Web (`hostgrid-web`)

Consola operativa web de **HostGrid** (React + TypeScript + Vite + Tailwind CSS, conforme a WCAG 2.1 AA) empaquetada sobre `nginx:1.27-alpine` endurecido con cabeceras OWASP (OSHP), *rate limiting* en rutas de autenticación/enrolamiento y soporte de proxy inverso HTTP o HTTPS/TLS 1.3 con mTLS hacia `hostgrid-server`.

- **Código fuente y documentación completa:** https://github.com/tecno-consultores/HostGrid
- **Licencia:** GNU General Public License v3.0 (`GPL-3.0`)
- **Usuario de ejecución:** no-root `nginx` (`UID 101:101`)
- **Puerto expuesto:** `8080`
- **Etiquetas disponibles:** `0.1.0`, `latest`

---

## Características de seguridad de la imagen

- Build multi-stage (`node:22-alpine` -> `nginx:1.27-alpine`) ejecutando `npm ci --ignore-scripts` y `web/.npmrc` (`ignore-scripts=true`).
- Contenedor no-root (`101:101`), `server_tokens off`, compatible con sistema de archivos raíz `read_only: true`, `cap_drop: [ALL]` y `no-new-privileges:true`.
- Cabeceras HTTP de seguridad en la SPA: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy` y `Content-Security-Policy` estricta.
- Protección `limit_req_zone` (`429 Too Many Requests`) sobre `/api/v1/auth/login`, `/api/v1/auth/mfa/verify` y `/api/v1/enrollments/register`.
- Proxy hacia upstream HTTPS fijado a `proxy_ssl_protocols TLSv1.3;` con verificación opcional de CA y certificado cliente mTLS.

---

## Módulos de la consola

- **Flota y detalle de servidores (`/`, `/hosts/:hostId`):** vista ejecutiva y técnica, *Capability Probe*, SBOM, tendencia histórica Lynis, *drift* entre snapshots y exportación de reportes (`JSON`, `SARIF 2.1.0`, `Markdown`, `HTML`).
- **CVEs y catálogo EOL offline (`/cves`):** búsqueda inversa global por CVE/paquete, importación offline OSV/Trivy/OVAL y catálogo EOL.
- **Importación Air-Gapped (`/import`):** carga validada de `.bundle` firmados y reportes *agentless* POSIX.
- **Gobernanza de parcheo (`/governance`):** planes `PatchPlan`, precheck de repositorios, `Dry-Run`, aprobación `Maker-Checker` con Step-Up MFA, oleadas canario, `Safe Mode` y verificador WORM SHA-256.
- **Operaciones, RBAC y telemetría (`/operations`):** tokens de enrolamiento, registro de bundles firmados, administración de usuarios RBAC, Vault AES-256-GCM, webhooks HMAC-SHA256, historial de entregas y visor de métricas Prometheus.

---

## Inicio rápido con Docker Compose

```yaml
services:
  web:
    image: <tu-namespace>/hostgrid-web:0.1.0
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

### Ejemplo con upstream HTTPS / mTLS (`server:8443`)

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

## Variables de entorno

| Variable | Requerida | Valor por defecto | Descripción |
| :--- | :---: | :--- | :--- |
| `HOSTGRID_WEB_UPSTREAM_URL` | No | `http://server:8000` | URL base del Control Plane (`http://` o `https://`) |
| `HOSTGRID_WEB_UPSTREAM_CA` | No | — | Ruta al PEM de CA de confianza (requiere upstream `https://`) |
| `HOSTGRID_WEB_UPSTREAM_CLIENT_CERT` | No | — | Certificado cliente PEM para mTLS hacia `hostgrid-server` |
| `HOSTGRID_WEB_UPSTREAM_CLIENT_KEY` | No | — | Clave privada cliente PEM para mTLS hacia `hostgrid-server` |

## Healthcheck

- Endpoint proxied `GET http://127.0.0.1:8080/healthz` (reenviado al Control Plane).
- Límite máximo de carga configurado para bundles air-gapped y tool bundles: `client_max_body_size 55m`.
