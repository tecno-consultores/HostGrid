# Arquitectura de HostGrid

> **HostGrid** es un plano de control centralizado de auditoría de postura de seguridad, análisis offline de CVEs consciente de distribución, detección de deriva (*drift*) y parcheo gobernado para flotas de servidores Linux en producción real (entornos sin Internet, redes *air-gapped* y sistemas *legacy*/EOL).

---

## 1. Visión y Principios Arquitectónicos Innegociables

El diseño completo de HostGrid se rige por siete invariantes técnicos que condicionan cada módulo del agente, del plano de control y de la consola web:

| # | Principio | Invariante de Diseño | Implementación en HostGrid |
| :--- | :--- | :--- | :--- |
| **1** | **Offline-First** | Cero acceso a Internet desde nodos monitoreados. | El Servidor Central es el único punto autorizado para actualizar bases de CVEs, tablas EOL y empaquetar herramientas portables firmadas. |
| **2** | **Cero Dependencias en Agente** | Binario único estático sin Python, Node ni `glibc` moderna. | Agente en Go `1.27` compilado con `CGO_ENABLED=0` para `linux/amd64`, `linux/arm64` y `linux/386` (kernels Linux `>= 3.2`); para kernels `2.6.x`, BusyBox, BSD o Solaris se usa el colector POSIX `agentless/collect_posix.sh`. |
| **3** | **Modelo Pull Seguro** | Cero puertos de escucha en los servidores auditados. | El agente inicia siempre conexiones salientes TLS 1.3 (HTTPS/mTLS) hacia el Control Plane o nodo Relay. |
| **4** | **Herramientas Aisladas** | Prohibido instalar paquetes en el host (`apt`/`yum`). | Toda herramienta externa (ej. Lynis portable) se distribuye desde el servidor, se verifica con Ed25519 + SHA-256 y se ejecuta aislada bajo `/opt/hostgrid/tools/`. |
| **5** | **CVE Distro-Aware** | Sin falsos positivos por *backports* ni escaneo local. | El agente extrae solo el inventario SBOM (`/var/lib/dpkg/status`, base RPM o `apk`); el servidor cruza contra OSV/OVAL/Trivy offline y catálogo EOL. |
| **6** | **Degradación Controlada** | Ningún módulo falla por ausencia de herramientas modernas. | *Capability Probe* inicial detecta kernel, distro, sistema `init` y binarios; registra `not_supported_on_os` cuando no aplica y selecciona el recolector clásico equivalente. |
| **7** | **Gobernanza por Diseño** | Ningún cambio en producción sin verificación previa ni auditoría. | Verificación de repositorios, `Dry-Run` obligatorio, flujo `Maker-Checker`, despliegue canario, `Safe Mode` con *rollback* y bitácora WORM encadenada por HMAC-SHA256 con trigger PG17 y `REVOKE` en `hostgrid_app`. |

---

## 2. Vista de Componentes del Sistema

```mermaid
flowchart TB
    subgraph HOST["Nodo Monitoreado (Sin Internet)"]
        AG["hostgrid-agent (Binario Go estático)"]
        PR["Capability Probe (OS, Kernel, Init, Bins)"]
        CO["Colectores Nativos (SBOM, Net, Sysctl, Services, Repos)"]
        TO["Runner Aislado (/opt/hostgrid/tools/lynis)"]
        AG --> PR
        AG --> CO
        AG --> TO
    end

    subgraph LEGACY["Nodo Legacy Extremo (Plan B)"]
        SH["collect_posix.sh (POSIX /bin/sh sin agente Go)"]
    end

    subgraph DMZ["Subred Cerrada / DMZ"]
        RL["Nodo Relay (Proxy HTTPS/mTLS + Caché de Bundles Firmados)"]
    end

    subgraph CP["Control Plane (FastAPI + Python 3.12)"]
        API["API REST v1 (OpenAPI 3.1 + Servidor MCP)"]
        NORM["Normalizador SARIF + Deduplicación"]
        CVE["Motor CVE Offline (OSV/OVAL/Trivy DB)"]
        EOL["Detector EOL Offline"]
        DRIFT["Motor de Drift (Diff entre Snapshots)"]
        ART["Gestor de Artefactos Firmados (Ed25519)"]
        GOV["Motor de Gobernanza (Dry-Run + Maker-Checker)"]
        WORM["Bitácora WORM (HMAC-SHA256 + Post-Commit SIEM)"]
        WRK["Worker Dedicado (app.worker: SKIP LOCKED)"]
        API --> NORM
        API --> ART
        API --> GOV
        NORM --> CVE
        NORM --> EOL
        NORM --> DRIFT
        NORM --> WORM
        GOV --> WORM
    end

    subgraph DATA["Persistencia (PG17 sin Redis/KeyDB)"]
        MIG["db-migrate one-shot (Alembic + rol hostgrid_app)"]
        DB[("PostgreSQL 17: hostgrid_app NOSUPERUSER + UNLOGGED rate_limit_hits + webhook_outbox + background_jobs")]
        STORE["Almacén de Bundles y Caché CVE"]
        SIEM["Syslog SIEM RFC 5424/5425 (udp/tcp/tls)"]
    end

    subgraph OPS["Consola de Operaciones"]
        WEB["Frontend Web (React + TypeScript + Tailwind + Nginx)"]
    end

    AG -- "HTTPS/mTLS directo (Modo LAN)" --> API
    AG -- "HTTPS/mTLS vía Relay (Modo DMZ)" --> RL
    RL -- "Reenvío + Descarga de Bundles" --> API
    AG -. "Exportación física .bundle (Air-Gapped)" .-> WEB
    SH -. "SSH + Ingesta JSON (Agentless)" .-> API
    WEB -- "REST JSON + JWT/RBAC" --> API
    MIG --> DB
    CP --> DB
    WRK --> DB
    WORM -. "Post-commit RFC 5424/5425" .-> SIEM
    CP --> STORE
```

### Responsabilidades por Capa

1. **Agente (`agent/`)**:
   - Ejecuta la detección de capacidades (*Capability Probe*) sin asumir binarios modernos.
   - Recolecta hechos objetivos del sistema de archivos y sockets sin ejecutar código no verificado.
   - Verifica firma Ed25519 y hash SHA-256 de herramientas portables antes de extraer o invocar procesos.
   - Opera en modos CLI: `run` (daemon), `scan` (ejecución única hacia API), `scan --offline-export` (generación de `.bundle` firmado para redes *air-gapped*), `patch` (parcheo gobernado + prefetch offline de rollback) y `rotate-credential`.
2. **Plan B Agentless (`agentless/`)**:
   - Script POSIX `/bin/sh` puro para *appliances* cerrados o kernels antiguos donde un binario Go moderno no pueda arrancar.
3. **Plano de Control (`server/`) y Worker Dedicado (`--profile worker`)**:
   - Arranque con separación de privilegios PostgreSQL 17: el init-container one-shot `db-migrate` aplica migraciones Alembic (`0001`–`0009`, serializadas con `pg_advisory_lock`) y provisiona el rol runtime `hostgrid_app` (`NOSUPERUSER NOBYPASSRLS`, `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs`), con el que operan exclusivamente `server` y `worker`.
   - Autentica usuarios humanos (JWT `15m` + renovación deslizante acotada por TTL absoluto `sat` + Argon2id + MFA TOTP + RBAC) y nodos monitoreados (enrolamiento único -> credencial rotativa/mTLS).
   - Normaliza reportes de Lynis y recolectores nativos a un esquema unificado compatible con SARIF 2.1.0, evalúa estado EOL, cruza paquetes contra feeds CVE conscientes de *backports*, calcula riesgo contextual, computa el *drift* contra el snapshot previo y persiste todo evento crítico en la bitácora WORM (`HMAC-SHA256` con `HOSTGRID_AUDIT_HMAC_KEY` + emisión SIEM post-commit RFC 5424/5425 `udp://`/`tcp://`/`tls://`).
   - Escalado multi-worker sin dependencias externas (cero Redis/KeyDB): tabla PostgreSQL 17 `UNLOGGED` `rate_limit_hits` (obligatoria si `HOSTGRID_UVICORN_WORKERS > 1`, arranque fail-closed en caso contrario), colas `webhook_outbox` y `background_jobs` reclamadas cooperativamente vía `FOR UPDATE SKIP LOCKED` por el servicio standalone `worker` (`python3 -m app.worker`), y agregación de métricas Prometheus multiproceso (`HOSTGRID_METRICS_MULTIPROC_DIR`).
4. **Consola Web (`web/`)**:
   - Interfaz operativa en modo oscuro de alta densidad informativa (WCAG 2.2 AA verificada con `@axe-core/playwright`): vista de flota, detalle de servidor con comparación de *drift*, búsqueda inversa global de CVEs, importador *air-gapped* de `.bundle` (timeout sincronizado `180s`), telemetría Prometheus, cola de gobernanza y controles de sesión endurecidos (`10m` de inactividad para `admin`/`approver`, `15m` estándar y purga total de almacenamiento en `logout()`).

---

## 3. Topologías de Conectividad

HostGrid soporta tres modos de conectividad nativa para el agente y un modo complementario *agentless*.

### 3.1. Modo 1: LAN / VPN sin Internet (Pull Directo)

```mermaid
flowchart LR
    A["hostgrid-agent (Servidor Linux)"] -- "1. HTTPS/mTLS: Enrolamiento y Heartbeat" --> B["Control Plane (FastAPI)"]
    B -- "2. Manifiesto + Bundle Lynis firmado (Ed25519)" --> A
    A -- "3. Verifica firma + Ejecuta Lynis aislado" --> A
    A -- "4. POST /api/v1/snapshots (SBOM + Lynis + Probe)" --> B
```

### 3.2. Modo 2: Subred Cerrada vía Nodo Relay (DMZ)

El nodo Relay actúa exclusivamente como proxy de reenvío allow-list (fail-closed en TLS 1.3 entrante salvo `--allow-insecure-http` en loopback) y caché en disco por *streaming* (`http.ServeContent`) con deduplicación `singleflight`, cuota LRU configurable mediante `--max-cache-bytes` / `HOSTGRID_RELAY_MAX_CACHE_BYTES` (`536870912` bytes por defecto) o `--max-cache-mb` / `HOSTGRID_RELAY_MAX_CACHE_MB` (`512` MiB por defecto, fail-closed ante valores `<= 0` o conflicto explícito entre ambos), más `--auth-cache-ttl` (`30s`), `--upstream-timeout` (`30s`), `--max-forward-mb` (`32`) y `--max-bundle-mb` (`50`). **El Relay nunca posee la clave privada Ed25519**; si un Relay fuera comprometido, no puede falsificar herramientas ejecutables en los agentes porque cada agente valida la firma contra la clave pública fijada durante su enrolamiento.

```mermaid
sequenceDiagram
    participant AG as "hostgrid-agent"
    participant RL as "Nodo Relay DMZ"
    participant CP as "Control Plane"

    AG->>RL: "GET /api/v1/bundles/lynis/3.1.4/manifest"
    alt "Bundle en caché local del Relay"
        RL-->>AG: "Manifiesto + Firma Ed25519 + Tarball"
    else "Cache Miss en Relay"
        RL->>CP: "GET /api/v1/bundles/lynis/3.1.4/manifest + /download"
        CP-->>RL: "Artefacto firmado (Ed25519 + SHA-256)"
        RL-->>AG: "Manifiesto + Firma Ed25519 + Tarball"
    end
    AG->>AG: "Verifica Ed25519 y SHA-256 antes de extraer a /opt/hostgrid/tools"
    AG->>RL: "POST /api/v1/snapshots (TLS mTLS/Token)"
    RL->>CP: "Reenvía Snapshot sin modificar payload"
    CP-->>RL: "201 Created (snapshot_id, findings_summary)"
    RL-->>AG: "201 Created"
```

### 3.3. Modo 3: Air-Gapped Total (Exportación `.bundle`)

```mermaid
flowchart LR
    A["hostgrid-agent scan --offline-export /tmp/host.bundle"] -- "1. Empaqueta snapshot + lynis-report.dat + manifest.json + SHA-256" --> B["Archivo .bundle (tar.gz)"]
    B -- "2. Transferencia física controlada (USB/Bastión)" --> C["Operador en Consola Web"]
    C -- "3. Upload POST /api/v1/snapshots/import-bundle" --> D["Control Plane"]
    D -- "4. Valida límites, anti-zip-slip, SHA-256 y firma" --> E["Ingesta normalizada y Drift"]
```

### 3.4. Plan B Agentless (Sistemas Legacy Extremos)

En servidores donde no es viable ejecutar un binario compilado en Go `1.27` (por ejemplo, kernels `2.6.x`, entornos BusyBox/BSD/Solaris o *appliances* de solo lectura), un operador o bastión ejecuta `agentless/collect_posix.sh` vía SSH (`ssh -T host < collect_posix.sh > host.json`) y envía el JSON resultante al endpoint `POST /api/v1/snapshots/import-agentless`.

---

## 4. Pipeline de Ingesta, Normalización, Riesgo Contextual y Drift

```mermaid
flowchart LR
    IN["Snapshot Entrante (API / .bundle / Agentless)"] --> VAL["Validación Estricta + Límites + Integridad"]
    VAL --> PARSE["Parser lynis-report.dat + Colectores Nativos"]
    PARSE --> EOL["Detector EOL Offline (OS/Version)"]
    PARSE --> CVE["Motor CVE Distro-Aware (SBOM + Backports)"]
    EOL --> NORM["Normalizador SARIF + Fingerprint SHA-256"]
    CVE --> NORM
    PARSE --> NORM
    NORM --> RISK["Scoring Contextual (Exposición Red + EOL + Entorno)"]
    RISK --> DRIFT["Motor de Drift (Diff vs Snapshot N-1)"]
    DRIFT --> DB["Persistencia Atómica + Bitácora WORM"]
```

1. **Normalización y Deduplicación**: Cada hallazgo de `lynis`, `native_net`, `native_systemd`, `cve_engine` o `eol_engine` produce un `fingerprint` SHA-256 determinista. Si dos fuentes reportan el mismo problema (por ejemplo, un servicio expuesto y un aviso relacionado), se vinculan o deduplican conservando la evidencia completa.
2. **Evaluación EOL**: Si el sistema operativo superó su fecha de fin de soporte (*End of Life*), el detector emite un hallazgo `eol_engine` con severidad mínima `critical` y factor multiplicador de riesgo en la puntuación del host.
3. **Riesgo Contextual**: Un CVE `medium` o `high` en un paquete cuyo demonio está escuchando activamente en `0.0.0.0` o `::` (detectado por `native_net`) eleva su `contextual_score` y su severidad efectiva a `critical`, documentando explícitamente la cadena de evidencia en `contextual_factors`.
4. **Cálculo de Drift**: Comparando el conjunto de `fingerprint` del `Snapshot N` frente al `Snapshot N-1` del mismo host, el servidor clasifica cada hallazgo como `new`, `resolved` o `persisted`, y calcula el delta del índice de endurecimiento (`hardening_index_delta`) y variación de CVEs críticos/altos.

---

## 5. Modelo de Amenazas (STRIDE) y Límites de Confianza

### 5.1. Límites de Confianza

- **TB-1 (Red Host -> Control Plane/Relay)**: Canal potencialmente hostil o segmentado; requiere TLS 1.3 y autenticación explícita del host.
- **TB-2 (Cadena de Suministro de Herramientas)**: El servidor distribuye ejecutables/scripts a toda la flota; un paquete alterado comprometería todos los nodos.
- **TB-3 (Archivo `.bundle` Air-Gapped)**: Ingesta manual de archivos comprimidos generados fuera de línea; expuesto a *zip-slip*, *zip-bomb*, JSON malformado y suplantación de identidad de host.
- **TB-4 (Consola Web y API)**: Superficie expuesta a operadores y auditores; riesgo de escalada de privilegios (BFLA/BOLA) e inyección.
- **TB-5 (Persistencia y Auditoría WORM)**: Registros históricos que sirven como evidencia forense y de cumplimiento.

### 5.2. Matriz STRIDE y Controles Obligatorios

| Categoría | Amenaza Concreta | Límite | Controles Implementados por Diseño |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Agente falso enviando snapshots falsificados o suplantando otro host. | TB-1 / TB-3 | Token de enrolamiento de un solo uso con expiración; credencial rotativa por host / certificado cliente mTLS; asociación estricta `host_id <-> credencial`; verificación de huella en `.bundle`. |
| **Tampering** | Modificación de Lynis portable en tránsito, en caché del Relay o mediante sobrescritura no autorizada (*tool poisoning*). | TB-2 | Firma criptográfica **Ed25519** fail-closed (`422` si falta `HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64` al subir `signature_b64`) y hash **SHA-256** del tarball verificados antes de extraer; el Relay nunca posee la clave privada; sobrescritura/reactivación de bundles existentes restringida a `admin` (`403` + `AU-2` WORM antes de escribir a disco). |
| **Tampering** | Ataque *Zip-Slip* / *Path Traversal* al importar `.bundle` o extraer herramientas. | TB-2 / TB-3 | Rechazo absoluto de rutas absolutas, segmentos `..`, *symlinks*, *hardlinks* y archivos especiales; lectura en streaming con techo `MAX_TAR_MEMBERS=2000` y `max_bundle_uncompressed_bytes`; validación estricta de nombres con regex y `os.path.realpath`. |
| **Repudiation** | Borrado o alteración retroactiva de aprobaciones de parcheo o snapshots. | TB-5 | Bitácora **WORM** encadenada por **HMAC-SHA256** (`HOSTGRID_AUDIT_HMAC_KEY >= 32` chars obligatorio en producción; `seq_num` monotónico + `prev_record_hash`), serializada con `pg_advisory_xact_lock`, protegida por trigger PostgreSQL `trg_audit_logs_worm_immutable` (`BEFORE UPDATE OR DELETE`) y `REVOKE UPDATE, DELETE, TRUNCATE` al rol runtime `hostgrid_app` (`NOSUPERUSER NOBYPASSRLS`). |
| **Information Disclosure** | Recolección accidental de secretos del host, SSRF hacia metadatos cloud o fuga de credenciales en código/logs. | TB-1 / TB-4 | Colectores de solo lectura sin leer `/etc/shadow` ni claves privadas; cero secretos hardcodeados y rechazo de `.env* > 0600`; guardia anti-SSRF con transporte IP fijada que desenvuelve `ipv4_mapped` IPv6 y bloquea `not addr.is_global` (incluyendo CGNAT `100.64.0.0/10` e IMDS `100.100.100.200`/`169.254.169.254`); errores opacos en producción. |
| **Denial of Service** | *Zip-bomb*, *spoofing* de `X-Forwarded-For`, bypass de rate-limit multi-worker o payloads gigantes. | TB-3 / TB-4 | Conteo de bytes en *streaming* con techo configurable (`25 MB` comprimido / `100 MB` descomprimido / `MAX_TAR_MEMBERS=2000`); resolución *rightmost untrusted hop* validada contra `HOSTGRID_TRUSTED_PROXY_CIDRS`; arranque fail-closed si `HOSTGRID_UVICORN_WORKERS > 1` con `HOSTGRID_RATE_LIMIT_BACKEND=memory` (tabla PG17 `UNLOGGED` `rate_limit_hits`); paginación acotada (`limit <= 100`) y timeouts sincronizados (`180s` en cargas). |
| **Elevation of Privilege** | Inyección de comandos en el agente, bypass de RBAC en API/MCP o *tool poisoning* BiDi en MCP. | TB-1 / TB-4 | Prohibición total de `sh -c` e interpolación de strings en Go (`exec.Command` con argumentos fijos); RBAC evaluado dentro de la capa de servicios (`admin`, `approver`, `operator`, `viewer`); compuerta determinista Mode 1 (`$0`) anti-tool-poisoning/BiDi en MCP; contenedores `read_only` con `cap_drop: [ALL]` y cero montajes `/var/run/docker.sock`. |

### 5.3. Reglas de Endurecimiento del Agente y del Control Plane

- **Agente Go**:
  - Nunca invoca un shell (`sh -c`, `bash -c`). Todo comando externo usa `exec.Command` con ruta validada y lista explícita de argumentos.
  - Permisos estrictos: `/etc/hostgrid/agent.json` en `0600` (solo `root`), `/opt/hostgrid/tools/` en `0700` propiedad de `root:root`.
  - Validación de manifiesto y descarga atómica en directorio temporal con limpieza garantizada ante fallo.
- **Control Plane Python y Worker Dedicado**:
  - **Separación de privilegios PostgreSQL 17 y WORM HMAC-SHA256**: el servicio one-shot `db-migrate` ejecuta `alembic upgrade head` (`0001`–`0009`, serializadas vía `pg_advisory_lock`) y provisiona `hostgrid_app` (`NOSUPERUSER NOBYPASSRLS`, `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs`, `REVOKE CREATE ON SCHEMA public`). Tanto `server` como el `worker` independiente (`--profile worker`, `python3 -m app.worker`) autentican exclusivamente como `hostgrid_app`. En `HOSTGRID_ENV=production` se exige `HOSTGRID_AUDIT_HMAC_KEY` (`>= 32` chars) para encadenar `audit_logs` con **HMAC-SHA256**, reforzado por el trigger PostgreSQL `trg_audit_logs_worm_immutable` (`0006`).
  - **Validación estricta, proxy anti-spoofing y HA fail-closed**: todos los esquemas Pydantic de entrada aplican `ConfigDict(extra="forbid")`, normalización Unicode `NFKC` y rechazo de caracteres de control `\x00-\x1F`; `extract_client_ip` recorre `X-Forwarded-For` de derecha a izquierda solo si el peer pertenece a `HOSTGRID_TRUSTED_PROXY_CIDRS` (`_is_https_request()` ignora `X-Forwarded-Proto` cuando `HOSTGRID_TRUST_PROXY_HEADERS=false`); arranque fail-closed en `Settings` y `server/docker-entrypoint.sh` si `HOSTGRID_UVICORN_WORKERS > 1` con `HOSTGRID_RATE_LIMIT_BACKEND=memory`, usando la tabla PostgreSQL 17 `UNLOGGED` `rate_limit_hits` (`pg_advisory_xact_lock`) junto con las colas `webhook_outbox` y `background_jobs` (`FOR UPDATE SKIP LOCKED`, cero Redis/KeyDB).
  - **Cadena de suministro y artefactos**: `tool_bundles.py` valida fail-closed (`422`) cualquier `signature_b64` cuando falta `HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64`, aplica techo en streaming (`MAX_TAR_MEMBERS=2000` + `max_bundle_uncompressed_bytes`), y restringe la sobrescritura/reactivación de bundles existentes a `admin` (`403` + evento `AU-2` WORM antes de escribir en disco/BD); parseo OVAL XML mediante `defusedxml` (`forbid_dtd`, `forbid_entities`, `forbid_external`); caché local SHA-256 de feeds CVE en `HOSTGRID_CVE_CACHE_DIR`.
  - **Identidad, sesiones DISA STIG V6R5 y Vault**: verificación Argon2id en tiempo constante (`>= 15` chars), historial de contraseñas (`5`), bloqueo tras `3` intentos (`15` min, `423 Locked`), JWT de `15` min con renovación deslizante `/api/v1/auth/refresh` acotada por tiempo absoluto `sat` (`HOSTGRID_SESSION_MAX_LIFETIME_MINUTES=480`), cierre por inactividad en UI de **`10` min** para roles privilegiados (`admin`/`approver`, `15` min estándar) con purga total de almacenamiento del navegador en `logout()`, arranque fail-fast en `HOSTGRID_ENV=production` ante SQLite o `HOSTGRID_VAULT_KEYRING_JSON` vacío, y MFA TOTP RFC 6238 (QR SVG offline ISO/IEC 18004, guard anti-replay `mfa_last_totp_step`, desafíos pre-auth CSPRNG de 300s / máx. 5 intentos, códigos de recuperación regenerables y **Step-Up MFA** vía `X-HostGrid-StepUp-Code`) respaldado por `VaultCryptoEnvelope` AES-256-GCM con keyring versionado (`kid`) y zeroización en memoria (`ephemeral_secret_buffer`).
  - **Cabeceras OWASP OSHP, Syslog SIEM post-commit RFC 5425 y Anti-SSRF**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy` diferenciada para SPA/API/HTML report, `Cache-Control: no-store` en `/api/*`, `Strict-Transport-Security` condicional bajo HTTPS, `server_tokens off`, `proxy_ssl_protocols TLSv1.3;` en Nginx, deshabilitación de `/docs` y `/openapi.json` en `HOSTGRID_ENV=production`, timeouts de carga sincronizados a `180s` (`UPLOAD_TIMEOUT_MS` + Nginx), emisor SIEM post-commit (`after_commit`/`after_rollback`) en `HOSTGRID_SYSLOG_SIEM_URL` con soporte `udp://`, `tcp://` y **RFC 5425 `tls://`** (`HOSTGRID_SYSLOG_CA_CERT` y `SyslogSiemSink.flush` con `threading.Condition` sin *busy-polling* + descarga `asyncio.to_thread`), y guardia anti-SSRF con transporte IP fijada rechazando `not addr.is_global` tras desenvolver `ipv4_mapped` IPv6.
  - **SBOM, publicación y ejecución aislada**: generación offline de SBOM **CycloneDX 1.5** exacto desde lockfiles (`make sbom` / `tools-packaging/build_sbom.sh`) con firma Ed25519 opcional, compilación de binarios estáticos Go (`make build-agent`, `make build-relay`) y publicación multi-arch Docker Hub estrictamente locales (`make publish-images`, sin `release.yml`), construcción de paquetes Linux `.deb` **exclusivamente en Launchpad PPA** (`ppa:sinfallas/stuff`, sin constructores locales `.deb`/`.rpm`), contenedores endurecidos (`read_only: true`, `no-new-privileges:true`, `cap_drop: [ALL]`, red interna aislada para PostgreSQL) y QA socketless sin `/var/run/docker.sock` (`chaos-proxy` no-root `UID 10001`).

---

## 6. Arquitectura de Gobernanza para Parcheo (Fase 3)

Toda operación mutante sobre los servidores monitoreados sigue una máquina de estados estricta y auditable antes de ejecutar un solo comando de gestor de paquetes:

```mermaid
stateDiagram-v2
    [*] --> DRAFT: "Operador crea Plan de Parcheo"
    DRAFT --> REPO_PRECHECK: "Verifica conectividad y firma de repositorios en hosts"
    REPO_PRECHECK --> FAILED_PRECHECK: "Repo inalcanzable o sin GPG"
    REPO_PRECHECK --> DRY_RUN_READY: "Precheck OK (repo_access_ok y gpg_verified)"
    DRY_RUN_READY --> FAILED_DRY_RUN: "Simulación apt/dnf/yum/zypper/apk falla"
    DRY_RUN_READY --> PENDING_APPROVAL: "Simulación Dry-Run verificada"
    DRY_RUN_READY --> CANCELLED: "Operador cancela (WORM)"
    PENDING_APPROVAL --> REJECTED: "Approver rechaza (WORM)"
    PENDING_APPROVAL --> CANCELLED: "Operador cancela (WORM)"
    PENDING_APPROVAL --> APPROVED: "Approver distinto al creador aprueba"
    APPROVED --> CANCELLED: "Operador cancela antes de ejecutar (WORM)"
    APPROVED --> CANARY_WAVE: "Ejecución en grupo canario (Wave 1)"
    CANARY_WAVE --> ROLLED_BACK: "Safe Mode detecta fallo post-parche (rollback desacoplado)"
    CANARY_WAVE --> ROLLOUT_IN_PROGRESS: "Canario saludable"
    ROLLOUT_IN_PROGRESS --> ROLLED_BACK: "Degradación en oleada N"
    ROLLOUT_IN_PROGRESS --> COMPLETED: "Todas las oleadas exitosas (WORM)"
    FAILED_PRECHECK --> [*]
    FAILED_DRY_RUN --> [*]
    CANCELLED --> [*]
    REJECTED --> [*]
    ROLLED_BACK --> [*]
    COMPLETED --> [*]
```

Invariantes de gobernanza:
1. **Separación de funciones (`Maker-Checker`)**: El usuario que solicita/crea un `PatchPlan` (`operator` o `admin`) no puede aprobarlo (`approver_id != created_by`).
2. **Pre-verificación activa de repositorios y GPG**: El agente comprueba activamente repositorios y llaveros firmados (`access_ok` + `gpg_verified`) para `apt`, `dnf`, `yum`, `zypper` y `apk`; un nodo sin firma verificada es bloqueado en `FAILED_PRECHECK`.
3. **Safe Mode y Rollback Offline Desacoplado**: Antes de aplicar cambios críticos, el agente guarda versiones y archivos de paquetes previos en `/var/lib/hostgrid/rollback/<plan_id>/`, verifica el estado real de servicios (`systemd`, `OpenRC` y `SysVinit status`) más conectividad al Control Plane, y ejecuta el rollback con contexto desacoplado (`context.WithoutCancel`) para sobrevivir a cancelaciones o timeouts del contexto principal.

---

## 7. Exposición Model Context Protocol (MCP)

El Control Plane separa estrictamente los adaptadores de transporte (`server/app/api/v1/` y `server/app/mcp/`) de los casos de uso (`server/app/services/`):

1. **RBAC en capa de servicios (`ActorContext`)**: La verificación de permisos (`admin`, `approver`, `operator`, `viewer`) se ejecuta dentro de los servicios de dominio pasando el contexto de identidad autenticado, nunca confiando únicamente en `Depends()` de FastAPI. El dispatcher JSON-RPC 2.0 (`server/app/mcp/dispatcher.py`) expone **9 herramientas de solo lectura** (`list_hosts`, `get_host_detail`, `get_snapshot_drift`, `list_snapshot_findings`, `search_cves`, `export_host_report`, `list_eol_catalog`, `verify_worm_audit`, `list_patch_plans`) tanto vía HTTP (`POST /api/v1/mcp`) como por transporte CLI stdio autenticado (`python -m app.mcp --stdio` con `HOSTGRID_MCP_TOKEN`).
2. **Esquemas estrictos y anotaciones MCP**: Cada herramienta declara un modelo Pydantic v2 heredado de `StrictBaseModel` (`extra="forbid"`, normalización NFKC) para generar su `inputSchema` JSON y sus hints (`readOnlyHint`, `destructiveHint`, `idempotentHint`).
3. **Compuerta de aprobación para mutaciones**: La única herramienta mutante expuesta vía MCP es `propose_patch_plan` (`operator`/`admin`), la cual únicamente crea un `PatchPlan` gobernado que sigue requiriendo simulación `Dry-Run` y aprobación humana `Maker-Checker` en la cola `GovernanceQueue`. Nunca expone aprobación ni ejecución automática de parches.
