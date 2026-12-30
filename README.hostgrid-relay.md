# HostGrid Relay (`hostgrid-relay`)

Zero-dependency static Go (`CGO_ENABLED=0`) DMZ Relay node for **HostGrid**. Operates as an allow-listed TLS 1.3 / mTLS reverse proxy between agents in segmented subnets and the Control Plane (`hostgrid-server`), maintaining a local SHA-256 verified cache of signed portable tool bundles **without ever holding Ed25519 private keys**.

- **Source code & full documentation:** https://github.com/tecno-consultores/HostGrid
- **License:** GNU General Public License v3.0 (`GPL-3.0-only`)
- **Runtime user:** non-root `hostgrid` (`UID 10001:10001`)
- **Exposed port:** `8443`
- **Available tags:** `0.3.3`, `0.3.2`, `0.3.1`, `0.3.0`, `0.2.0`, `latest`

---

## Container Security Features

- Static Go `1.27` binary (`CGO_ENABLED=0`, `-mod=readonly -trimpath`) copied onto minimal `alpine:3.25` with CA certificates and non-root user `10001:10001`.
- Compatible with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.
- Forwards strictly allow-listed agent protocol routes (`enroll`, `heartbeat`, `rotate-credential`, `snapshots`, `patch-jobs`, `bundles`).
- **Fail-closed inbound TLS 1.3** (`--tls-cert` + `--tls-key` mandatory unless `--allow-insecure-http` is explicitly set on a loopback address) and outbound TLS 1.3 / mTLS to the Control Plane.
- Streaming disk bundle cache (`http.ServeContent`) with `singleflight` deduplication, configurable LRU disk quota (`--max-cache-bytes` / `HOSTGRID_RELAY_MAX_CACHE_BYTES` default `536870912` bytes, or `--max-cache-mb` / `HOSTGRID_RELAY_MAX_CACHE_MB` default `512` MiB; fail-closed on `<= 0` or conflicting values), configurable `--auth-cache-ttl` (default `30s`), `--upstream-timeout` (`30s`), `--max-forward-mb` (`32`), `--max-bundle-mb` (`50`), SHA-256 verification, and architecture disambiguation (`?arch=`). Even if a Relay is compromised, it cannot forge executable bundles because agents verify Ed25519 signatures against the public key pinned at enrollment.

---

## Quick Start with Docker Compose

```yaml
services:
  relay:
    image: sinfallas/hostgrid-relay:0.3.3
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
      HOSTGRID_RELAY_HEALTH_CLIENT_CERT: /etc/hostgrid/certs/health-client.crt
      HOSTGRID_RELAY_HEALTH_CLIENT_KEY: /etc/hostgrid/certs/health-client.key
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
| `HOSTGRID_RELAY_MAX_CACHE_BYTES` | `--max-cache-bytes` | `536870912` (512 MiB) | Maximum LRU disk cache quota in bytes (fail-closed on `<= 0`, non-numeric, or explicit conflict with `--max-cache-mb` / `HOSTGRID_RELAY_MAX_CACHE_MB`) |
| `HOSTGRID_RELAY_MAX_CACHE_MB` | `--max-cache-mb` | `512` (512 MiB) | Maximum LRU disk cache quota in MiB (fail-closed on `<= 0`, non-numeric, or explicit conflict with `--max-cache-bytes` / `HOSTGRID_RELAY_MAX_CACHE_BYTES`) |
| `HOSTGRID_RELAY_AUTH_CACHE_TTL` | `--auth-cache-ttl` | `30s` | Agent Bearer authentication cache TTL |
| `HOSTGRID_RELAY_UPSTREAM_TIMEOUT` | `--upstream-timeout` | `30s` | Upstream JSON request timeout |
| `HOSTGRID_RELAY_MAX_FORWARD_MB` | `--max-forward-mb` | `32` | Maximum forwarded agent request body size in MiB |
| `HOSTGRID_RELAY_MAX_BUNDLE_MB` | `--max-bundle-mb` | `50` | Maximum single cached tool bundle size in MiB |
| `HOSTGRID_RELAY_TLS_CERT` | `--tls-cert` | *(required)* | Inbound TLS 1.3 certificate PEM (fail-closed) |
| `HOSTGRID_RELAY_TLS_KEY` | `--tls-key` | *(required)* | Inbound TLS 1.3 private key PEM (fail-closed) |
| `HOSTGRID_RELAY_ALLOW_INSECURE_HTTP` | `--allow-insecure-http` | `false` | Permit plain HTTP strictly on loopback (`127.0.0.1`/`localhost`) for local dev/testing |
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
