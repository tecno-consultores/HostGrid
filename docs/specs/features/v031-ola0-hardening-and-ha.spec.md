<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Feature Spec: Wave 1 (`v0.3.1`) — Ola 0 Hardening, Multi-Worker HA & Socketless QA

- **Spec-ID:** SPEC-HG-031
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `server/app/`, `server/tests/`, `web/src/`, `deploy/`, `docker-compose.qa.yml`, `scripts/`, `architecture/`, `.agents/`
- **Updated:** 2026-12-29
- **Approved-From:** Ola 0 Hardening Plan — commit `53d1afc` / release `v0.3.1` (user approved `2026-12-22`, documented in `CHANGELOG.md`)

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL never mount `/var/run/docker.sock` in QA, chaos, or helper containers (`docker-compose.qa.yml`, `scripts/make-in-docker.sh`); chaos latency/jitter injection shall execute exclusively through a non-root socketless `chaos-proxy` (`UID 10001`, `read_only: true`, `cap_drop: [ALL]`).
- **REQ-002** `[MUST]` (`Ubiquitous`): WHEN deployed via `deploy/docker-compose.yml`, THE SYSTEM SHALL run a one-shot `db-migrate` container applying Alembic migrations and provisioning a `NOSUPERUSER NOBYPASSRLS` role (`hostgrid_app`) with `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs`, and `server`/`worker` shall authenticate as `hostgrid_app` with HMAC-SHA256 WORM chaining (`HOSTGRID_AUDIT_HMAC_KEY >= 32` chars in production).
- **REQ-003** `[MUST]` (`Unwanted`): IF `HOSTGRID_UVICORN_WORKERS > 1` while `HOSTGRID_RATE_LIMIT_BACKEND=memory`, THEN THE SYSTEM SHALL fail closed at startup; `extract_client_ip` shall trust `X-Forwarded-For` only from `HOSTGRID_TRUSTED_PROXY_CIDRS` peers walking right-to-left.
- **REQ-004** `[MUST]` (`Unwanted`): IF a `tool_bundle` upload supplies `signature_b64` without `HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64`, or exceeds `MAX_TAR_MEMBERS` or `max_bundle_uncompressed_bytes` during streaming extraction, THEN THE SYSTEM SHALL reject the upload with HTTP `422`.
- **REQ-005** `[MUST]` (`Ubiquitous`): WHEN validating outbound webhook IPs, `_is_ip_blocked` SHALL unwrap `ipv4_mapped` IPv6 addresses and block all non-global addresses (`not addr.is_global`), including CGNAT (`100.64.0.0/10`) and cloud metadata (`100.100.100.200`, `169.254.169.254`).
- **REQ-006** `[MUST]` (`Ubiquitous`): `SyslogSiemSink.flush` SHALL block via `threading.Condition` without busy-polling and async lifespans shall offload flushing via `asyncio.to_thread`; `app.services.cve.ecosystems` shall decouple `feed_parsers.py` and `matcher.py` with zero circular imports.
- **REQ-007** `[MUST]` (`Ubiquitous`): Privileged roles (`admin`, `approver`) SHALL terminate idle UI sessions after 10 minutes, `logout()` shall purge browser storage after server revocation, absolute session lifetime shall cap JWT refresh, and all MCP tool descriptors shall pass deterministic `$0` offline BiDi/injection linting.

## 2. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `docker-compose.qa.yml:L361` | `test/shell_scripts.bats:L822`, `test/shell_scripts.bats:L839` | `0` `/var/run/docker.sock` mounts, `@sha256:` pinned, hardened socketless `chaos-proxy` + fail-closed `make-in-docker.sh` |
| REQ-002 | MUST | PASS | `server/app/db/role_bootstrap.py:L61` | `server/tests/test_postgres_integration.py:L1093`, `server/tests/test_ola0_hardening_and_mcp_poisoning.py:L484` | Live PG17 `hostgrid_app` `NOSUPERUSER NOBYPASSRLS` + `REVOKE audit_logs`/`alembic_version`, Settings-bound WORM HMAC-SHA256 |
| REQ-003 | MUST | PASS | `server/app/core/rate_limit.py:L103` | `server/tests/test_ola0_hardening_and_mcp_poisoning.py:L138`, `server/tests/test_ola0_hardening_and_mcp_poisoning.py:L344` | Fail-closed multi-worker memory check + loopback-only default + `ipv4_mapped` + rightmost XFF/`X-Forwarded-Proto` |
| REQ-004 | MUST | PASS | `server/app/services/artifacts/tool_bundles.py:L408` | `server/tests/test_ola0_hardening_and_mcp_poisoning.py:L91`, `web/src/api/__tests__/client.unit.ts:L368` | Ed25519 fail-closed + streaming cap (`MAX_TAR_MEMBERS=2000`) + `180s` upload timeout behavioral timer proof |
| REQ-005 | MUST | PASS | `server/app/services/alerts_service.py:L42` | `server/tests/test_ola0_hardening_and_mcp_poisoning.py:L119` | `not addr.is_global` + `ipv4_mapped`/NAT64/multicast/trailing-dot FQDN blocking + strict port/IDNA Punycode `Host`/SNI validation |
| REQ-006 | MUST | PASS | `server/app/core/syslog_sink.py:L182` | `server/tests/test_ola0_hardening_and_mcp_poisoning.py:L583` | Live UDP socket `threading.Condition` drain + `asyncio.to_thread(flush_syslog_sink)` + acyclic CVE imports |
| REQ-007 | MUST | PASS | `server/app/services/auth_service.py:L429`, `web/src/context/AuthContext.tsx:L22` | `web/src/context/__tests__/AuthContext.unit.tsx:L82`, `web/e2e/auth-mfa-stig.spec.ts:L121`, `server/tests/test_ola0_hardening_and_mcp_poisoning.py:L326` | Strict 10m privileged idle across sliding refresh, ordered storage/caches purge on `logout()`, absolute session TTL, Mode 1 MCP gate |
