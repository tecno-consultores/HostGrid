# 🗺️ Hoja de Ruta — HostGrid

> Política de hoja de ruta viva (`roadmapPolicy: "living"` en `.qa-11x.json`): este archivo mantiene exclusivamente hitos activos (`🚧 En Progreso`) o planificados (`⏳ Pendiente`). Todos los hitos completados al `100%` se gradúan a [`CHANGELOG.md`](CHANGELOG.md).

| Hito | Alcance | Prioridad | Estado | Progreso |
| :--- | :--- | :--- | :--- | :--- |

> ✅ *Sin hitos activos ni pendientes por ahora. Para el historial completo de entregas (`v0.1.0`–`v0.3.3`: Fases 0–3, Bloque 3, Hitos 5–9 y Gobernanza QA-11X Enterprise), consulta [`CHANGELOG.md`](CHANGELOG.md).*

## Entregas Históricas Graduadas

- **`v0.1.0`** — Fases 0–3, Bloque 3, Hito 5 (MFA TOTP, Step-Up MFA, Vault AES-256-GCM, OSHP, `defusedxml`, CycloneDX 1.5) e Hito 6 (rate limiting, Prometheus, backup/restore PG17, webhooks HMAC-SHA256 y UI operativa) → ver [`CHANGELOG.md`](CHANGELOG.md).
- **`v0.2.0`** — Hito 7 y Gobernanza QA-11X Enterprise (DISA STIG V6R5, Syslog RFC 5424, `zypper`/rollback, paridad 100% UI, mutación `Mutmut`/`Stryker` y E2E real Chromium Playwright + `@axe-core/playwright`) → ver [`CHANGELOG.md`](CHANGELOG.md).
- **`v0.3.0`** — Hitos 8–9 (Estabilidad Día 2 `0007`: retención BD, Outbox/Jobs PG17 `SKIP LOCKED`, Syslog Post-Commit TLS 1.3, parcheo real Debian; y Escala Multi-Worker/HA `0008`: lock Alembic PG, rate limit `UNLOGGED`, métricas multiproc, worker dedicado y carga k6 de flota) → ver [`CHANGELOG.md`](CHANGELOG.md).
- **`v0.3.1` – `v0.3.3`** — Hardening Ola 0 (`db-migrate` + `hostgrid_app`, WORM HMAC-SHA256, QA socketless, anti-SSRF/XFF, [SPEC-HG-031](docs/specs/features/v031-ola0-hardening-and-ha.spec.md)), E2E CI/CD, convergencia QA-11X (3 rondas, `0009`) y política de paquetes Linux exclusivamente en Launchpad PPA → ver [`CHANGELOG.md`](CHANGELOG.md).
