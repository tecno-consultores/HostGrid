# HostGrid Relay (`hostgrid-relay`)

Nodo Relay DMZ estático en Go (`CGO_ENABLED=0`, cero dependencias externas) de **HostGrid**. Actúa como proxy inverso allow-list sobre TLS 1.3 / mTLS entre agentes desplegados en subredes segmentadas y el Control Plane (`hostgrid-server`), manteniendo una caché local verificada por SHA-256 de bundles portables firmados **sin poseer nunca claves privadas Ed25519**.

- **Código fuente y documentación completa:** https://github.com/tecno-consultores/HostGrid
- **Licencia:** GNU General Public License v3.0 (`GPL-3.0`)
- **Usuario de ejecución:** no-root `hostgrid` (`UID 10001:10001`)
- **Puerto expuesto:** `8443`
- **Etiquetas disponibles:** `0.1.0`, `latest`

---

## Características de seguridad de la imagen

- Binario estático compilado en Go (`CGO_ENABLED=0`, `-mod=readonly -trimpath`) copiado sobre `alpine:3.21` mínimo con certificados CA y usuario no-root `10001:10001`.
- Compatible con `read_only: true`, `cap_drop: [ALL]` y `no-new-privileges:true`.
- Reenvía únicamente rutas *allow-list* del protocolo de agentes (`enroll`, `heartbeat`, `rotate-credential`, `snapshots`, `patch-jobs`, `bundles`).
- Exige **TLS 1.3 mínimo** tanto en el canal entrante de agentes (con mTLS opcional mediante `--client-ca`) como hacia el Control Plane *upstream*.
- Caché local de bundles verificada contra SHA-256 y desambiguada por arquitectura (`?arch=`). Si el Relay fuera comprometido, no puede firmar ni falsificar herramientas porque cada agente valida la firma Ed25519 con la clave pública fijada en su enrolamiento.

---

## Inicio rápido con Docker Compose

```yaml
services:
  relay:
    image: <tu-namespace>/hostgrid-relay:0.1.0
    restart: unless-stopped
    read_only: true
    tmpfs:
      - /tmp:size=32M,noexec,nosuid,nodev
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    environment:
      HOSTGRID_RELAY_LISTEN: ":8443"
      HOSTGRID_RELAY_UPSTREAM: https://server:8443
      HOSTGRID_RELAY_CACHE_DIR: /var/cache/hostgrid-relay
      HOSTGRID_RELAY_TLS_CERT: /etc/hostgrid/certs/relay.crt
      HOSTGRID_RELAY_TLS_KEY: /etc/hostgrid/certs/relay.key
      HOSTGRID_RELAY_CLIENT_CA: /etc/hostgrid/certs/ca.pem
      HOSTGRID_RELAY_UPSTREAM_CA: /etc/hostgrid/certs/ca.pem
      HOSTGRID_RELAY_UPSTREAM_CLIENT_CERT: /etc/hostgrid/certs/relay-client.crt
      HOSTGRID_RELAY_UPSTREAM_CLIENT_KEY: /etc/hostgrid/certs/relay-client.key
      HOSTGRID_RELAY_HEALTH_CA: /etc/hostgrid/certs/ca.pem
      HOSTGRID_RELAY_HEALTH_CLIENT_CERT: /etc/hostgrid/certs/relay-client.crt
      HOSTGRID_RELAY_HEALTH_CLIENT_KEY: /etc/hostgrid/certs/relay-client.key
    volumes:
      - hostgrid_relay_cache:/var/cache/hostgrid-relay
      - ./certs/relay:/etc/hostgrid/certs:ro
    ports:
      - "127.0.0.1:8443:8443"
    healthcheck:
      test: ["CMD", "/usr/local/bin/hostgrid-relay", "healthcheck"]
      interval: 15s
      timeout: 5s
      retries: 5

volumes:
  hostgrid_relay_cache:
```

---

## Variables de entorno y banderas CLI

| Variable de entorno | Bandera CLI | Valor por defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `HOSTGRID_RELAY_LISTEN` | `--listen` | `:8443` | Dirección y puerto de escucha |
| `HOSTGRID_RELAY_UPSTREAM` | `--upstream` | *(requerida)* | URL HTTPS del Control Plane (`https://...`) |
| `HOSTGRID_RELAY_CACHE_DIR` | `--cache-dir` | `/var/cache/hostgrid-relay` | Directorio persistente de caché de bundles verificados |
| `HOSTGRID_RELAY_TLS_CERT` | `--tls-cert` | — | Certificado PEM TLS 1.3 entrante |
| `HOSTGRID_RELAY_TLS_KEY` | `--tls-key` | — | Clave privada PEM TLS 1.3 entrante |
| `HOSTGRID_RELAY_CLIENT_CA` | `--client-ca` | — | CA PEM para exigir mTLS a los agentes |
| `HOSTGRID_RELAY_UPSTREAM_CA` | `--upstream-ca` | — | CA PEM de confianza para el Control Plane |
| `HOSTGRID_RELAY_UPSTREAM_CLIENT_CERT` | `--upstream-client-cert` | — | Certificado cliente mTLS hacia el Control Plane |
| `HOSTGRID_RELAY_UPSTREAM_CLIENT_KEY` | `--upstream-client-key` | — | Clave cliente mTLS hacia el Control Plane |
| `HOSTGRID_RELAY_HEALTH_URL` / `CA` / `CLIENT_CERT` / `KEY` | subcomando `healthcheck` | auto (`localhost`) | Parámetros TLS 1.3/mTLS para la sonda de salud |

---

## Volúmenes y Healthcheck

- **Volumen de caché:** `/var/cache/hostgrid-relay` (propiedad `10001:10001`).
- **Certificados *(opcional, `:ro`)*:** `/etc/hostgrid/certs`.
- **Healthcheck nativo:** `/usr/local/bin/hostgrid-relay healthcheck` (soporta TLS 1.3 y mTLS sin requerir `curl` ni `wget`).
- **Versión:** `/usr/local/bin/hostgrid-relay version`.
