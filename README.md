# HostGrid

**Plano de control centralizado para auditoría de postura de seguridad, análisis offline de CVEs consciente de distribución, detección de deriva (*drift*) y parcheo gobernado para flotas de servidores Linux.**

Diseñado específicamente para operar en entornos de producción reales: servidores sin acceso a Internet, redes *air-gapped* y sistemas Linux *legacy* o en fin de vida (EOL).

---

## Principios Arquitectónicos

1. **Offline-First**: Ningún servidor monitoreado necesita acceso a Internet jamás; el Servidor Central concentra la actualización de bases de CVEs, tablas EOL y artefactos portables firmados.
2. **Cero dependencias en el Agente**: `hostgrid-agent` se compila como binario único estático en Go `1.27` (`CGO_ENABLED=0`) para `linux/amd64`, `linux/arm64` y `linux/386` (kernels Linux `>= 3.2`), sin Python, Node ni `glibc` moderna. Para kernels `2.6.x`, BusyBox, BSD o Solaris se dispone del colector POSIX `agentless/collect_posix.sh`.
3. **Modelo Pull Seguro**: El agente solo abre conexiones salientes TLS 1.3 (HTTPS/mTLS) hacia el Control Plane o nodo Relay; nunca expone puertos entrantes.
4. **Herramientas Aisladas y Versionadas**: Prohibido instalar paquetes en el host (`apt`/`yum`); herramientas como Lynis portable se descargan firmadas (Ed25519 + SHA-256) y viven aisladas en `/opt/hostgrid/tools/`.
5. **Análisis de CVEs Distro-Aware**: El agente extrae el inventario SBOM (`/var/lib/dpkg/status`, base RPM o `apk`) y el servidor lo cruza contra feeds conscientes de *backports* (OSV/OVAL/Trivy offline) y tablas EOL.
6. **Degradación Controlada (*Capability Probe*)**: Detecta kernel, distro, sistema `init` y binarios presentes; si una comprobación no aplica (ej. `systemd` en `SysVinit`), registra `not_supported_on_os` y usa el recolector clásico equivalente.
7. **Gobernanza desde el Diseño**: Pre-verificación de repositorios, `Dry-Run` obligatorio, aprobación `Maker-Checker`, despliegue canario, `Safe Mode` con *rollback* y bitácora de auditoría inmutable tipo WORM (encadenada por **HMAC-SHA256** con `HOSTGRID_AUDIT_HMAC_KEY`, trigger PostgreSQL `trg_audit_logs_worm_immutable` y rol runtime `hostgrid_app` sin privilegios `UPDATE`/`DELETE`/`TRUNCATE`).

---

## Estructura del Monorepo

```text
HostGrid/
├── README.md                  # Guía principal del proyecto
├── ARCHITECTURE.md            # Arquitectura, diagramas Mermaid y modelo de amenazas STRIDE
├── SPEC.md                    # Contratos REST v1, esquema de BD, protocolo agente y formato .bundle
├── Makefile                   # Compilación cruzada Go, lint/tests en Docker y gestión de despliegue
├── agent/                     # Agente estático Go (CGO_ENABLED=0) + ejecutor Safe Mode (Fase 3)
├── relay/                     # Nodo Relay DMZ estático Go (proxy allow-list + caché de bundles firmados)
├── agentless/                 # Recolector POSIX /bin/sh para hosts legacy extremos
├── server/                    # Control Plane Python 3.12+ (FastAPI, SQLAlchemy 2.0, Alembic)
├── web/                       # Consola de operaciones (React + TypeScript + Vite + Tailwind)
├── tools-packaging/           # Empaquetado y firma Ed25519 de herramientas portables (Lynis)
└── deploy/                    # Docker Compose endurecido (incluyendo perfil relay) y plantilla .env.example
```

Documentación de referencia:
- [ARCHITECTURE.md](./ARCHITECTURE.md) — Topologías LAN / Relay / Air-Gapped, pipeline de ingesta, STRIDE y gobernanza.
- [SPEC.md](./SPEC.md) — Esquema de base de datos (`22/22` tablas), esquema SARIF unificado, protocolo agente-servidor, formato `.bundle` y contratos OpenAPI (`73/73` endpoints).
- [SECURITY.md](./SECURITY.md) — Versiones soportadas, controles DISA STIG V6R5 / Ola 0 / OWASP y política de reporte responsable.
- [TESTING.md](./TESTING.md) — Matriz QA-11X de 14 capas en Docker efímero sin root (Regla Cero).
- [ROADMAP.md](./ROADMAP.md) — Hoja de ruta viva (hitos activos y planificados; entregas históricas en `CHANGELOG.md`).
- [CHANGELOG.md](./CHANGELOG.md) — Historial completo de cambios por versión (`Keep a Changelog`).
- Guías de imágenes Docker Hub: [README.hostgrid-server.md](./README.hostgrid-server.md) · [README.hostgrid-web.md](./README.hostgrid-web.md) · [README.hostgrid-relay.md](./README.hostgrid-relay.md).
- Decisiones de arquitectura y especificaciones EARS: [docs/adr/](./docs/adr/) ([ADR-0001](./docs/adr/0001-record-architecture-decisions.md), [ADR-0002](./docs/adr/0002-offline-first-static-agent-and-worm-governance.md)) y [docs/specs/](./docs/specs/) ([SPEC-HG-031](./docs/specs/features/v031-ola0-hardening-and-ha.spec.md)).

---

## Inicio Rápido

### Prerrequisitos

- Docker Engine, Docker Compose v2 (`docker compose`) y GNU `make` en el host (sin montar `/var/run/docker.sock` en contenedores; `./scripts/make-in-docker.sh` solo envuelve targets puros sin Docker y falla cerrado si falta `make` en el host para targets Docker).
- No requiere Go, Python ni Node instalados en el host: todas las compilaciones, linters y suites corren dentro de contenedores Docker efímeros sin root.

### 1. Configurar variables de entorno (despliegue)

Copia la plantilla y genera secretos criptográficos únicos en `deploy/.env` con permisos estrictos `0600` (nunca hagas commit de `deploy/.env`):

```bash
cp deploy/.env.example deploy/.env
chmod 600 deploy/.env
# Generar contraseñas y claves aleatorias (>= 32 bytes) requeridas por `db-migrate` y `HOSTGRID_ENV=production`:
openssl rand -hex 32   # Usar para POSTGRES_PASSWORD (admin de BD y `db-migrate`)
openssl rand -hex 32   # Usar para HOSTGRID_APP_DB_PASSWORD (rol runtime `hostgrid_app` NOSUPERUSER NOBYPASSRLS)
openssl rand -hex 32   # Usar para HOSTGRID_JWT_SECRET
openssl rand -hex 32   # Usar para HOSTGRID_AUDIT_HMAC_KEY (cadena WORM HMAC-SHA256 obligatoria en producción)
printf '{"k1":"%s"}\n' "$(openssl rand -base64 32)"  # Usar para HOSTGRID_VAULT_KEYRING_JSON (AES-256-GCM)
```

### 2. Comandos disponibles (`Makefile` ejecutado en Docker)

Todas las tareas de compilación, linting y pruebas se invocan con `make <target>` y se ejecutan en contenedores Docker efímeros sin root:

```bash
make help               # Lista todos los targets disponibles
make validate-compose   # Valida docker-compose.yml, overlay syslog, integration y qa
make generate-pki       # Genera CA interna, certificados TLS 1.3/mTLS y par Ed25519 en deploy/certs/
make build-agent        # Compila hostgrid-agent estático Go 1.27 (CGO_ENABLED=0) para amd64, arm64 y 386
make build-relay        # Compila hostgrid-relay estático Go 1.27 (CGO_ENABLED=0) para amd64 y arm64
make qa-lint            # Compuerta L01-L02: gofmt/vet/golangci-lint (CC<=5), ruff, mypy --strict, tsc/eslint, shellcheck, lint_workflows, compose y secretos
make qa-unit            # Compuerta L03: pytest (>=95%), go test, vitest (>=95% líneas/stmts/funcs/ramas) y BATS
make qa-parity          # Compuerta L04: integración real PostgreSQL 17, migraciones 0001-0009, rol hostgrid_app y trigger WORM HMAC-SHA256
make qa-contracts       # Compuerta L05: salud topológica AST, cero vistas UI huérfanas, paridad ORM (22/22), API <-> UI (73/73), PG17 migration safety y spec conformance
make qa-bdd             # Compuerta L06: contratos API caja negra con Karate Labs
make qa-e2e-browser     # Compuerta L07: Playwright Chromium real + @axe-core/playwright + web/e2e/accessibility.e2e.ts (WCAG 2.2 AA)
make qa-mutation        # Compuerta L08: mutación real Mutmut (7 módulos críticos en server/) + Stryker (web/) con MSI >= 80%
make test-e2e-stack     # Compuerta L09: E2E full-stack mTLS + Relay + PG17 + parcheo en vivo + Syslog RFC 5424
make test-patching-real # Compuerta L09: parcheo y rollback real apt-get/dpkg (2.0.0 -> 1.0.0) en Debian efímero offline
make qa-perf            # Compuerta L10: prueba de carga smoke autenticada k6
make qa-perf-fleet      # Compuerta L10: carga concurrente de flota (20 agentes x 250 paquetes, 2 workers Uvicorn + PG17 UNLOGGED rate-limit)
make qa-dast            # Compuerta L11: escaneo DAST OWASP ZAP sobre OpenAPI
make scan-trivy         # Compuerta L11: Trivy config + fs (0 hallazgos HIGH/CRITICAL)
make qa-chaos           # Compuerta L12: observabilidad Prometheus + caos socketless chaos-proxy (0 docker.sock) + verificación WORM
make qa-calm            # Compuerta L13: valida modelo arquitectónico FINOS CALM
make qa-ast             # Compuerta L13: regenera grafo AST Graphify en Docker efímero
make certify            # Compuerta L13: ejecuta certificación QA-11X local estricta
make clean-cache        # Limpia cachés técnicas de Nivel 1 conservando reportes e imágenes
make sbom               # Genera SBOM CycloneDX 1.5 exacto (lockfiles) y firma Ed25519 en dist/sbom/
make backup-pg          # Respalda PostgreSQL 17 (.dump + SHA-256) en contenedor Docker
make restore-pg         # Restaura dump PostgreSQL 17 verificando SHA-256 y WORM
make publish-images     # Compila multi-arch (amd64/arm64), escanea Trivy y publica en Docker Hub
make bundle-lynis LYNIS_SOURCE_DIR=/ruta/lynis LYNIS_VERSION=3.1.4  # Empaqueta y firma Lynis portable
make up                 # Levanta PostgreSQL + db-migrate + Control Plane + Frontend Web
make down               # Detiene el stack
```

### 3. Generación de PKI TLS 1.3/mTLS e instalación en servidores Linux

Para generar una CA interna, certificados mTLS (`server`, `web`, `relay`, `agent`) y el par Ed25519 en `deploy/certs/` (excluido en `.gitignore`) dentro de Docker:

```bash
make generate-pki PKI_ARGS="--server-san DNS:controlplane.internal --relay-san DNS:relay.dmz"
```

Para instalar los binarios estáticos y sus servicios `systemd` o `SysVinit` en los nodos monitoreados o Relay DMZ:

```bash
# En cada servidor Linux monitoreado (soporta systemd y SysVinit automáticamente)
sudo ./deploy/install-host.sh --role agent --binary ./dist/agent/hostgrid-agent-linux-amd64

# En el nodo Relay DMZ (crea usuario hostgrid, /var/cache/hostgrid-relay y unidad systemd)
sudo ./deploy/install-host.sh --role relay --binary ./dist/relay/hostgrid-relay-linux-amd64
```

La integración continua en `.github/workflows/ci.yml` ejecuta automáticamente los linters, suites unitarias, pruebas contra PostgreSQL 17, el escenario E2E full-stack TLS 1.3/mTLS y el escaneo Trivy; la generación de binarios estáticos Go (`make build-agent`, `make build-relay`), SBOM (`make sbom`) y publicación de imágenes Docker multi-arch (`make publish-images` hacia Docker Hub, sin `release.yml` en GitHub Actions) se realiza localmente, mientras que los paquetes Linux `.deb` se construyen **exclusivamente en Launchpad PPA** (`ppa:sinfallas/stuff`: `hostgrid-agent` y `hostgrid-relay`).

---

## Uso del Agente y Herramientas (Fase 1)

### 1. Agente estático Go (`hostgrid-agent`)

Tras ejecutar `make build-agent`, los binarios estáticos (`amd64`, `arm64`, `386`) y sus sumas `SHA256SUMS` quedan disponibles en `dist/agent/`.

#### Enrolamiento (`enroll`) — Modo LAN, Relay/Proxy o mTLS

```bash
# Modo LAN directo con CA personalizada
./hostgrid-agent enroll \
  --server https://controlplane.internal:8443 \
  --token hg_enroll_xxxxxxxx \
  --mode lan \
  --env prod \
  --ca-cert /etc/hostgrid/ca.pem

# Modo subred cerrada vía Nodo Relay DMZ (HTTPS/mTLS directo al Relay; SIN --proxy)
./hostgrid-agent enroll \
  --server https://relay.dmz:8443 \
  --token hg_enroll_xxxxxxxx \
  --mode relay \
  --env dmz \
  --ca-cert /etc/hostgrid/certs/ca.pem \
  --client-cert /etc/hostgrid/certs/agent-client.crt \
  --client-key /etc/hostgrid/certs/agent-client.key

# Opcional: si el tráfico saliente atraviesa un proxy HTTP CONNECT corporativo (ej. Squid),
# añadir --proxy http://squid.corp:3128 (o definir HTTPS_PROXY / HTTP_PROXY / NO_PROXY)
```

El enrolamiento guarda la identidad del host en `/etc/hostgrid/agent.json` con permisos estrictos `0600` (configurable con `--config`).

#### Escaneo único (`scan`) y exportación *Air-Gapped* (`--offline-export`)

```bash
# Escaneo único con envío directo al Control Plane (o vía proxy_url/HTTPS_PROXY)
./hostgrid-agent scan --config /etc/hostgrid/agent.json

# Exportación air-gapped (.bundle tar.gz con manifest.json y manifest.sig) sin red
./hostgrid-agent scan \
  --offline-export /tmp/hostgrid-srv01.bundle \
  --env prod \
  --lynis-dir /opt/hostgrid/tools/lynis/3.1.4

# Escaneo sin ejecutar Lynis portable
./hostgrid-agent scan --config /etc/hostgrid/agent.json --skip-lynis
```

#### Modo daemon (`run`) con sondeo pull de `patch-jobs`

```bash
# Modo por defecto (SOLO LECTURA / dry-run): ejecuta escaneo inicial, heartbeats,
# escaneos programados y sondeo periódico de patch-jobs cada 60s sin mutar paquetes
./hostgrid-agent run --config /etc/hostgrid/agent.json

# Habilitar aplicación real de oleadas aprobadas (Maker-Checker + Safe Mode)
# e intervalo de sondeo de parches personalizado:
./hostgrid-agent run \
  --config /etc/hostgrid/agent.json \
  --allow-mutation=true \
  --patch-interval 2m

# Deshabilitar por completo el sondeo pull de patch-jobs en el daemon:
./hostgrid-agent run --config /etc/hostgrid/agent.json --patch-interval 0
```

#### Parcheo gobernado bajo demanda (`patch` — Fase 3)

```bash
# Modo por defecto (solo lectura): valida repositorios firmados (GPG) y reporta Dry-Run
# Soporta apt, dnf, yum, zypper (SUSE/openSUSE) y apk
./hostgrid-agent patch --config /etc/hostgrid/agent.json

# Aplicar oleadas aprobadas explícitamente con guardia Safe Mode, caché de rollback offline
# (/var/lib/hostgrid/rollback/<plan_id>/) y rollback selectivo con contexto desacoplado
./hostgrid-agent patch --config /etc/hostgrid/agent.json --allow-mutation
```

### 2. Nodo Relay DMZ (`hostgrid-relay` — Fase 3)

Tras ejecutar `make build-relay`, los binarios estáticos (`amd64`, `arm64`) y `SHA256SUMS` quedan en `dist/relay/`. El Relay solo reenvía rutas allow-list del protocolo de agentes y cachea bundles firmados (con verificación SHA-256 y desambiguación por `?arch=`) sin poseer nunca claves privadas Ed25519:

```bash
# Arranque endurecido con TLS 1.3 entrante + mTLS para agentes + mTLS saliente hacia Control Plane
./hostgrid-relay \
  --listen :8443 \
  --upstream https://controlplane.internal:8443 \
  --cache-dir /var/cache/hostgrid-relay \
  --tls-cert /etc/hostgrid/certs/relay.crt \
  --tls-key /etc/hostgrid/certs/relay.key \
  --client-ca /etc/hostgrid/certs/agents-ca.pem \
  --upstream-ca /etc/hostgrid/certs/server-ca.pem \
  --upstream-client-cert /etc/hostgrid/certs/relay-client.crt \
  --upstream-client-key /etc/hostgrid/certs/relay-client.key

# Sonda de salud TLS 1.3 / mTLS (usada por Docker HEALTHCHECK)
./hostgrid-relay healthcheck \
  --ca-cert /etc/hostgrid/certs/relay-ca.pem \
  --client-cert /etc/hostgrid/certs/health-client.crt \
  --client-key /etc/hostgrid/certs/health-client.key
```

Para levantarlo junto al Control Plane mediante Docker Compose:

1. Si el Control Plane corre detrás de Nginx/reverse proxy TLS (HTTP `:8000` por defecto), configura `HOSTGRID_RELAY_UPSTREAM=https://<proxy-tls>:8443` en `deploy/.env`.
2. Si deseas TLS/mTLS nativo directamente en el contenedor `server`, descomenta los montajes de certificados en `deploy/docker-compose.yml`, configura `HOSTGRID_TLS_CERTFILE`, `HOSTGRID_TLS_KEYFILE` (y opcionalmente `HOSTGRID_TLS_CA_CERTS`), define `HOSTGRID_SERVER_PORT=8443`, `HOSTGRID_API_PORT=8443`, `HOSTGRID_WEB_UPSTREAM_URL=https://server:8443` (con `HOSTGRID_WEB_UPSTREAM_CA` y opcionalmente `HOSTGRID_WEB_UPSTREAM_CLIENT_CERT`/`KEY` para que Nginx proxee sobre HTTPS/mTLS) y `HOSTGRID_RELAY_UPSTREAM=https://server:8443` (junto con `HOSTGRID_RELAY_HEALTH_*` cuando el Relay usa TLS/mTLS entrante).
3. Levanta con el perfil opcional:

```bash
docker compose --env-file deploy/.env -f deploy/docker-compose.yml --profile relay up -d --build
```

#### Logging Rotado y Reenvío Centralizado Syslog RFC 5424

Por defecto, `deploy/docker-compose.yml` utiliza el driver `json-file` con rotación acotada (`10m × 5`) para evitar fallos de arranque cuando no existe un colector Syslog local. Para activar el reenvío centralizado Syslog RFC 5424 de todos los contenedores junto con el envío SIEM de eventos WORM del servidor:

```bash
# 1. Definir en deploy/.env:
#    HOSTGRID_SYSLOG_ADDRESS=udp://rsyslog.internal:514
#    HOSTGRID_SYSLOG_SIEM_URL=udp://rsyslog.internal:514   # o tcp://siem.internal:514
# 2. Levantar con el overlay oficial RFC 5424:
docker compose --env-file deploy/.env \
  -f deploy/docker-compose.yml \
  -f deploy/docker-compose.syslog.yml up -d
```

### 3. Recolector Agentless POSIX (`agentless/collect_posix.sh`)

Para servidores *legacy* extremos o *appliances* donde no se despliegue el binario Go:

```bash
ssh -T root@legacy-host < agentless/collect_posix.sh > host.json
# Ingestar luego vía API: POST /api/v1/snapshots/import-agentless
```

### 4. Empaquetado y firma Ed25519 de Lynis portable (`tools-packaging/build_lynis_bundle.sh`)

Genera el tarball portable minimalista, el manifiesto canónico JSON y la firma Ed25519 en Base64 para distribuir Lynis desde el Control Plane:

```bash
./tools-packaging/build_lynis_bundle.sh \
  --source-dir /ruta/a/lynis-3.1.4 \
  --version 3.1.4 \
  --out-dir tools-packaging/out \
  --generate-key
# O usando una clave privada Ed25519 existente:
#   --privkey /ruta/segura/hostgrid-bundle-ed25519.key
```

Los endpoints `GET /api/v1/bundles/{tool}/{version}/manifest` y `/download` admiten el parámetro opcional `?arch=noarch|amd64|arm64|386` para resolver arquitecturas de forma determinista cuando existen múltiples binarios para una misma versión.

---

## Operación del Control Plane y Consola Web (Fases 2 y 3)

### Sincronización Offline de Feeds CVE (OSV / Trivy / OVAL)

Desde la consola web (`/cves`, desplegable *Sincronización Offline de Feeds CVE — Admin*) o vía API (`admin`):

```bash
# Importar feed offline OSV JSON, Trivy JSON u OVAL XML (anti-XXE) y re-evaluar toda la flota
curl -fsS -X POST http://127.0.0.1:8000/api/v1/cves/import-feed \
  -H "Authorization: Bearer $ADMIN_JWT" \
  -H "Content-Type: application/json" \
  -d '{"feed_format":"trivy","ecosystem":"Debian:12","payload":"...","rescan_fleet":true}'

# Re-evaluar manualmente los últimos snapshots de la flota contra el catálogo CVE cargado
curl -fsS -X POST http://127.0.0.1:8000/api/v1/cves/rescan-fleet \
  -H "Authorization: Bearer $ADMIN_JWT"
```

### Catálogo EOL Offline y Servidor MCP (JSON-RPC 2.0 sobre RBAC)

- **Catálogo EOL Offline (`/cves` -> *Catálogo EOL Offline* y `/api/v1/eol`)**:
  - Consulta filtrable (`GET /api/v1/eol?os_family=debian`), importación masiva offline (`POST /api/v1/eol/import`) y re-evaluación inmediata de hallazgos `eol_engine` + drift en toda la flota (`POST /api/v1/eol/reevaluate-fleet`).
- **Servidor MCP (`POST /api/v1/mcp` y `python -m app.mcp --stdio`)**:
  - Expone 9 herramientas de solo lectura (`list_hosts`, `get_host_detail`, `get_snapshot_drift`, `list_snapshot_findings`, `search_cves`, `export_host_report`, `list_eol_catalog`, `verify_worm_audit`, `list_patch_plans`) y la compuerta gobernada `propose_patch_plan` (`operator`/`admin`, requiriendo siempre `dry-run` y firma humana `Maker-Checker`).
- **Paquetes Linux vía Launchpad PPA (`ppa:sinfallas/stuff`)**:
  - La construcción de paquetes Linux `.deb` para `hostgrid-agent` y `hostgrid-relay` se realiza **exclusivamente en Launchpad.net** (`ppa:sinfallas/stuff`, repositorios `~sinfallas/+git/hostgrid-agent` y `~sinfallas/+git/hostgrid-relay`, sin generadores locales `.deb`/`.rpm`); para otras distribuciones Linux o instalaciones sin gestor de paquetes se distribuyen los binarios estáticos Go (`make build-agent`, `make build-relay`) junto con `deploy/install-host.sh`.

### Exportación de Reportes por Servidor (JSON / SARIF / Markdown / HTML)

Desde la vista de detalle de cada servidor (`/hosts/:hostId`) o directamente vía API (`viewer+`):

```bash
# Formatos soportados: json | sarif | markdown | html (imprimible a PDF con cabecera CSP estricta)
curl -fsS "http://127.0.0.1:8000/api/v1/reports/hosts/$HOST_ID?format=markdown" \
  -H "Authorization: Bearer $USER_JWT" -o reporte-host.md
curl -fsS "http://127.0.0.1:8000/api/v1/reports/hosts/$HOST_ID?format=html" \
  -H "Authorization: Bearer $USER_JWT" -o reporte-host.html
```

### Consola Web: Gobernanza (`/governance`) y Operaciones / Administración RBAC (`/operations`)

- **Consola Web (`/`, `/cves`, `/import`, `/governance`, `/telemetry`, `/operations`)**:
  - **Flota y Detalle (`/`, `/hosts/:hostId`)**: KPIs SQL globales, filtros combinados, paginación real, edición/descomisionado de hosts (`PATCH`/`DELETE /api/v1/hosts/{id}`), gráfica SVG `ScoreTrendChart` y exportación en 4 formatos (`JSON`, `SARIF`, `Markdown`, `HTML`).
  - **Telemetría (`/telemetry`)**: acceso `viewer+` al visor de métricas Prometheus 0.0.4 (`/api/v1/ops/metrics`), con historial de entregas para `operator+`.
  - **Gobernanza de Parcheo (`/governance`)**: creación de `PatchPlan` con buscador paginado de hosts (>100 nodos), diálogo nativo de detalle (`showModal()`), cancelación auditable (`POST /cancel`), aprobación `Maker-Checker` con Step-Up MFA (TOTP 6 dígitos o código de recuperación de 19 caracteres), oleadas canario, rollback Safe Mode y verificación WORM HMAC-SHA256.
  - **Operaciones y Administración RBAC (`/operations`)**: ciclo completo de tokens de enrolamiento (`listar`/`emitir`/`revocar`), catálogo paginado de bundles portables (`listar`/`registrar`/`descargar`/`activar-desactivar`), administración RBAC de usuarios, rotación Vault AES-256-GCM y CRUD completo de webhooks HMAC-SHA256 (`crear`/`editar`/`probar`/`eliminar`).
  - **Seguridad de sesión (DISA STIG V6R5 / Ola 0)**: contraseña mínima de 15 caracteres, bloqueo tras 3 intentos fallidos (`423 Locked`), JWT de 15 minutos con renovación deslizante (`/api/v1/auth/refresh`) acotada por tiempo absoluto de sesión (`sat` / `HOSTGRID_SESSION_MAX_LIFETIME_MINUTES=480`), cierre por inactividad de **10 minutos** para roles privilegiados (`admin`/`approver`) y 15 minutos para `operator`/`viewer`, purga total de almacenamiento del navegador (`sessionStorage`, `localStorage`, Cache API) al cerrar sesión (`logout()`), QR SVG offline ISO/IEC 18004 y regeneración de códigos de recuperación.

---

## Hoja de Ruta

- **Fase 0 (Completada)**: Estructura del monorepo, especificaciones técnicas (`ARCHITECTURE.md`, `SPEC.md`), manifiestos base (`pyproject.toml`, `go.mod`, `package.json`), `Makefile` y despliegue Docker endurecido.
- **Fase 1 (Completada)**: MVP de extremo a extremo en modo lectura:
  - Control Plane FastAPI + SQLAlchemy 2.0 + Alembic + parser `lynis-report.dat` + detector EOL offline + motor CVE distro-aware + motor de *drift* + bitácora WORM encadenada por SHA-256 + contratos base de gobernanza de parcheo (`server/app/services/patching/`).
  - Agente Go estático `amd64`/`arm64`/`386` con *Capability Probe*, colectores SBOM/red/sysctl/servicios/repos (incluyendo DEB822 `.sources`), soporte proxy/relay (`--proxy` y variables de entorno) + mTLS, exportación `.bundle` *air-gapped* y contratos base de actualización segura (`agent/internal/updater/`).
  - Recolector POSIX `agentless/collect_posix.sh`, empaquetador firmado `tools-packaging/build_lynis_bundle.sh`, consola Web MVP y suites completas de pruebas y linting.
- **Fase 2 (Completada)**:
  - Parsers offline de feeds CVE distro-aware para **OSV JSON**, **Trivy JSON** y **OVAL XML** (con bloqueo anti-XXE), endpoint `POST /api/v1/cves/import-feed`, re-evaluación global de flota `POST /api/v1/cves/rescan-fleet` y panel admin de importación offline en la consola web.
  - Exportación ejecutiva de reportes por servidor en **Markdown** (`format=markdown`) y **HTML imprimible a PDF** (`format=html`) con escape estricto anti-XSS, además de JSON y SARIF 2.1.0.
- **Fase 3 (Completada)**:
  - **Parcheo Gobernado de extremo a extremo**: API REST `/api/v1/patching/plans` (precheck de repositorios, simulación `Dry-Run`, aprobación `Maker-Checker` con `approver != creator`, oleadas canario progresivas y rollback `Safe Mode`), administración de usuarios RBAC `/api/v1/users`, endpoints *pull* del agente (`/api/v1/agents/{host_id}/patch-jobs`), consola web de Gobernanza (`/governance`) y bitácora WORM encadenada por SHA-256.
  - **Agente Go (`hostgrid-agent patch`)**: verificador nativo de repositorios/GPG, simulador `Dry-Run` (`apt`/`dnf`/`yum`/`apk`), aplicador no interactivo (`--allow-mutation` explícito, solo lectura por defecto) y guardia `Safe Mode` con rollback de versiones.
  - **Nodo Relay DMZ (`relay/`)**: binario estático Go (`CGO_ENABLED=0`) sin claves privadas Ed25519, enrutado allow-list exclusivo para protocolo de agentes, caché local verificada por SHA-256 de bundles firmados y perfil endurecido `relay` en `deploy/docker-compose.yml`.
- **Operación Avanzada y Empaquetado (Completada)**:
  - **Ciclo de credenciales y sesiones JWT**: rotación autónoma (`hostgrid-agent rotate-credential`), revocación individual de host, `/auth/logout` con `revoked_tokens`, `/auth/change-password`, `/users/{id}/reset-password` y migraciones Alembic DDL explícitas (`0001`, `0002`).
  - **Servidor MCP + Catálogo EOL Offline + Paquetes Launchpad PPA**: endpoint `POST /api/v1/mcp` y transporte `app.mcp --stdio` con RBAC por servicio, gestión offline de catálogo EOL (`/api/v1/eol*` + UI) y distribución `.deb` dedicada en Launchpad PPA (`ppa:sinfallas/stuff`).
  - **MFA TOTP RFC 6238 y Vault de Secretos AES-256-GCM**: enrolamiento TOTP (`otpauth://` + 8 códigos de recuperación), desafío pre-auth de 2 pasos (`POST /api/v1/auth/mfa/*`), protección anti-replay y keyring AES-256-GCM rotativo (`/api/v1/vault/*`, ceroización en memoria y `HOSTGRID_VAULT_KEYRING_JSON`).
- **Hito 5 — Endurecimiento de Seguridad y Cadena de Suministro (Completada)**:
  - Cabeceras HTTP OWASP (OSHP) en FastAPI/Nginx, `proxy_ssl_protocols TLSv1.3;`, parser OVAL migrado a `defusedxml`, **Step-Up MFA** (`X-HostGrid-StepUp-Code`) en aprobaciones/ejecución de parcheo y rotación Vault, historial de contraseñas Argon2id (`HOSTGRID_PASSWORD_HISTORY_DEPTH=5`), bloqueo configurable y SBOM **CycloneDX 1.5** firmado Ed25519 (`make sbom`).
- **Hito 6 — Operación en Producción, Observabilidad y Alertas (Completada)**:
  - *Rate limiting* por ventana deslizante (`429` + `Retry-After`) en FastAPI y Nginx, correlación `X-Request-ID`, logs JSON estructurados, métricas Prometheus (`/metrics` y `/api/v1/ops/metrics`), mantenimiento `/api/v1/ops/maintenance/prune`, respaldos verificados PostgreSQL 17 (`scripts/backup-postgres.sh`, `scripts/restore-postgres.sh`), webhooks salientes HMAC-SHA256 con guardia SSRF y panel operativo en consola web (`/operations`) con visor Prometheus e historial de entregas (`/api/v1/alerts/deliveries`).
- **Gobernanza QA-11X Enterprise (Completada)**:
  - Conector Thin-Repo (`AGENTS.md`, `.qa-11x.json`), documentación viva (`TESTING.md`, `SECURITY.md`, `ROADMAP.md`, `docs/adr/`), modelo arquitectónico **FINOS CALM** (`architecture/hostgrid.calm.json`), fronteras AST (`.agents/boundaries.json`), pirámide Docker efímera (`docker-compose.qa.yml`), pruebas BATS de scripts shell, hooks locales (`lefthook.yml`) y lockfiles congelados (`server/uv.lock`, `web/package-lock.json`, `web/.npmrc`).
- **Hito 7 — Release `v0.2.0` (Remediación Integral, DISA STIG V6R5, Syslog RFC 5424 y E2E Real — Completada)**:
  - Coherencia `0.2.0` + `GPL-3.0-only`, dual logging (`json-file` + `deploy/docker-compose.syslog.yml` + `HOSTGRID_SYSLOG_SIEM_URL`), controles DISA STIG V6R5 completos (migración `0006` + trigger PostgreSQL WORM inmutable + fail-fast producción), parcheo gobernado ampliado (`zypper`, `gpg_verified`, caché offline de rollback, contexto desacoplado), Relay DMZ fail-closed TLS 1.3 con caché streaming LRU y `singleflight`, paridad 100% API ↔ UI con CRUD completo y paginación real, cobertura `>= 95%` + mutación `Mutmut`/`Stryker` (`MSI >= 80%`) y E2E real Chromium Playwright + `@axe-core/playwright` WCAG 2.2 AA + colector Syslog RFC 5424 y parcheo en vivo.
- **Hitos 8–9 — Release `v0.3.0` (Estabilidad Día 2, Parcheo Real Debian y Escala Multi-Worker/HA — Completada)**:
  - Migraciones Alembic `0007`–`0008` (`background_jobs`, `webhook_outbox` con `FOR UPDATE SKIP LOCKED`, `rate_limit_hits` PostgreSQL `UNLOGGED` con `pg_advisory_xact_lock`, índice `ix_snapshots_host_ingested_at`), serialización multi-worker de migraciones (`pg_advisory_lock`) y bootstrap inicial, Syslog SIEM post-commit con soporte TLS 1.3 RFC 5425, retención automática por lotes con modo `dry_run`, rescan CVE asíncrono (`202 Accepted` + `/api/v1/ops/jobs*`), métricas Prometheus multi-worker (`HOSTGRID_METRICS_MULTIPROC_DIR`), servicio dedicado `worker` (`--profile worker`), prefetch offline de rollback + suite real `make test-patching-real` en Debian sin wrappers sintéticos y prueba de carga concurrente de flota `make qa-perf-fleet` (`20` agentes × `250` paquetes sobre 2 workers + PG17).
- **Release `v0.3.1` (Hardening Ola 0, HA Fail-Closed y QA Socketless — Completada)**:
  - Eliminación total de montajes `/var/run/docker.sock` (`chaos-proxy` no-root `UID 10001` reemplazando a `Pumba`), servicio one-shot `db-migrate` + rol PostgreSQL runtime `hostgrid_app` (`NOSUPERUSER NOBYPASSRLS`, `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs`), cadena WORM `HMAC-SHA256` (`HOSTGRID_AUDIT_HMAC_KEY`), resolución *rightmost untrusted hop* de `X-Forwarded-For` (`HOSTGRID_TRUSTED_PROXY_CIDRS`), fail-fast multi-worker si `rate_limit_backend=memory`, Ed25519 fail-closed + anti-tar-bomb en streaming (`MAX_TAR_MEMBERS=2000`) + timeout de subida sincronizado `180s`, SSRF endurecido (`not addr.is_global` + `ipv4_mapped`), cierre por inactividad `10m` para roles privilegiados + purga total de almacenamiento + TTL absoluto `sat`, `SyslogSiemSink` con `threading.Condition`, compuerta Mode 1 (`$0` offline) anti-tool-poisoning MCP, expansión `mutmut` a 7 módulos e imágenes Docker base sin CVEs (`0 HIGH/CRITICAL`).
- **Release `v0.3.2` (E2E CI/CD y Política Local Release — Completada)**:
  - Montaje explícito de `TMP_DIR` PKI y `HOSTGRID_AUDIT_HMAC_KEY` en `scripts/integration-e2e.sh` y `deploy/docker-compose.integration.yml`, y publicación local de imágenes Docker Hub.
- **Release `v0.3.3` (Convergencia QA-11X 3 Rondas, Hardening PG17/SSRF/WCAG y Paquetes Exclusivamente en Launchpad — Completada)**:
  - Convergencia integral en 3 rondas (`0009`, deadlock-free PG17 en WORM y Vault Step-Up MFA, revocación atómica JWT, SSRF NAT64/Punycode, QR ISO/IEC 18004 V7–V10, WCAG 2.2 AA, `zypper`/`libdnf5`/`dpkg hold`/SysVinit/systemd `UMask=0022`, Hypothesis + Go Fuzz L14, RBAC `admin` para sobrescritura de bundles `D-05`), eliminación de constructores locales `.deb`/`.rpm` (`build_linux_packages.sh`, `Dockerfile.packager`, `make package-linux`) dejando la construcción de paquetes Linux exclusivamente en Launchpad PPA (`ppa:sinfallas/stuff`).

---

## Licencia

Distribuido bajo licencia **GNU General Public License v3.0 (`GPL-3.0-only`)**. Consulta el archivo [LICENSE](./LICENSE).
