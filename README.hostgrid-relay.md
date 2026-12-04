# HostGrid Relay (`hostgrid-relay`)

Zero-dependency static Go (`CGO_ENABLED=0`) DMZ Relay node for **HostGrid**. Operates as an allow-listed TLS 1.3 / mTLS reverse proxy between agents in segmented subnets and the Control Plane (`hostgrid-server`), maintaining a local SHA-256 verified cache of signed portable tool bundles **without ever holding Ed25519 private keys**.

- **Source code & full documentation:** https://github.com/tecno-consultores/HostGrid
- **License:** GNU General Public License v3.0 (`GPL-3.0`)
- **Runtime user:** non-root `hostgrid` (`UID 10001:10001`)
- **Exposed port:** `8443`
- **Available tags:** `0.1.0`, `latest`

---

## Container Security Features

- Static Go binary (`CGO_ENABLED=0`, `-mod=readonly -trimpath`) copied onto minimal `alpine:3.21` with CA certificates and non-root user `10001:10001`.
- Compatible with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.
- Forwards strictly allow-listed agent protocol routes (`enroll`, `heartbeat`, `rotate-credential`, `snapshots`, `patch-jobs`, `bundles`).
- Enforces **TLS 1.3 minimum** on both inbound agent connections (with optional mTLS via `--client-ca`) and outbound upstream traffic to the Control Plane.
- Local bundle cache verified by SHA-256 and disambiguated by architecture (`?arch=`). Even if a Relay is compromised, it cannot forge executable bundles because agents verify Ed25519 signatures against the public key pinned at enrollment.

---

## Quick Start with Docker Compose

```yaml
services:
  relay:
    image: <your-namespace>/hostgrid-relay:0.1.0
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

## Environment Variables & CLI Flags

| Environment Variable | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `HOSTGRID_RELAY_LISTEN` | `--listen` | `:8443` | Listen address and port |
| `HOSTGRID_RELAY_UPSTREAM` | `--upstream` | *(required)* | Upstream Control Plane HTTPS URL (`https://...`) |
| `HOSTGRID_RELAY_CACHE_DIR` | `--cache-dir` | `/var/cache/hostgrid-relay` | Persistent cache directory for verified tool bundles |
| `HOSTGRID_RELAY_TLS_CERT` | `--tls-cert` | — | Inbound TLS 1.3 certificate PEM |
| `HOSTGRID_RELAY_TLS_KEY` | `--tls-key` | — | Inbound TLS 1.3 private key PEM |
| `HOSTGRID_RELAY_CLIENT_CA` | `--client-ca` | — | CA PEM to enforce agent mTLS |
| `HOSTGRID_RELAY_UPSTREAM_CA` | `--upstream-ca` | — | Custom CA PEM for the upstream Control Plane |
| `HOSTGRID_RELAY_UPSTREAM_CLIENT_CERT` | `--upstream-client-cert` | — | Outbound mTLS client certificate PEM |
| `HOSTGRID_RELAY_UPSTREAM_CLIENT_KEY` | `--upstream-client-key` | — | Outbound mTLS client private key PEM |
| `HOSTGRID_RELAY_HEALTH_URL` / `CA` / `CLIENT_CERT` / `KEY` | `healthcheck` subcommand | auto (`localhost`) | TLS 1.3 / mTLS parameters for health probe |

---

## Volumes & Healthcheck

- **Cache volume:** `/var/cache/hostgrid-relay` (owned by `10001:10001`).
- **Certificates *(optional, `:ro`)*:** `/etc/hostgrid/certs`.
- **Native healthcheck:** `/usr/local/bin/hostgrid-relay healthcheck` (supports TLS 1.3 and mTLS without `curl` or `wget`).
- **Version:** `/usr/local/bin/hostgrid-relay version`.
