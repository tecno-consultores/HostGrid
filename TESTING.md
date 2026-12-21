# 🛡️ Estrategia y Cuadro de Pruebas (TESTING.md) — HostGrid (`v0.2.0`)

- **Tier QA-11X:** `enterprise`
- **Stacks cubiertos:** `go` (`agent/`, `relay/`, Go `1.27`), `fastapi` (`server/`), `react-frontend` (`web/`), `bash-scripts` (`scripts/`, `deploy/`, `tools-packaging/`, `agentless/`)
- **Regla Cero:** Toda ejecución de pruebas, linters, migraciones, compilaciones y escáneres corre exclusivamente en contenedores Docker efímeros sin root (`--rm --restart=no --security-opt=no-new-privileges:true`, serializados 1 contenedor activo a la vez).

---

## Matriz Completa de 13 Capas de Verificación (`Makefile` / `./scripts/make-in-docker.sh`)

| Capa | Objetivo | Comando | Umbral / Compuerta |
| :--- | :--- | :--- | :--- |
| **L01 Estático & Estilo** | `gofmt`, `go vet`, `ruff`, `eslint --max-warnings 0`, `shellcheck -s sh/-s bash`, `lint_workflows.py`, `validate-compose` | `make qa-lint` | `0` errores/warnings |
| **L02 Tipado, CC y Secretos** | `mypy --strict`, `tsc --noEmit`, `golangci-lint` (`CC <= 5`), `scripts/verificar-secretos.sh` | `make qa-lint` | `CC <= 5`, `0` secretos |
| **L03 Unitarias, Cobertura y BATS** | `pytest` (`server/`), `go test` (`agent/`, `relay/`), `vitest` (`web/`), `bats` (`test/shell_scripts.bats`) + LCOV/Cobertura en `.agents/.cache/coverage/` | `make qa-unit` | `server >= 95%`, `web >= 95%` líneas/stmts/funcs y `>= 90%` ramas, `0` fallos |
| **L04 Paridad PostgreSQL 17 / ORM** | Migraciones Alembic `0001`–`0008` (`background_jobs`, `webhook_outbox`, `rate_limit_hits` `UNLOGGED`), lock de migración `pg_advisory_lock`, trigger WORM `trg_audit_logs_worm_immutable`, `pg_advisory_xact_lock`, cascadas FK | `make test-pg` / `make qa-parity` | `0` drift ORM vs DDL real PG17 |
| **L05 Contratos, AST y Huérfanos** | Salud topológica AST, cero vistas UI huérfanas, paridad ORM (`22/22`) y paridad API ↔ UI (`73/73`) | `make qa-contracts` | `0` violaciones, `0` huérfanos |
| **L06 BDD Caja Negra (Karate)** | Contratos HTTP autenticados, flujos nominales, jobs asíncronos, retención y `401`/`403`/`422` (`test/api_test.feature`, `test/ui_business_flow.feature`) | `make qa-bdd` | `100%` escenarios en verde |
| **L07 E2E Navegador Real + WCAG 2.2 AA** | **Playwright Chromium real** + `@axe-core/playwright` + `web/.lighthouserc.json` (MFA nativo `<dialog>` + QR offline, STIG lockout `401×3→423`, subida 45 MB Nginx `201`, `ScoreTrendChart` `getBBox()`, 4 descargas, geometría responsive) | `make qa-e2e-browser` | `4/4` specs PASS, `0` violaciones WCAG 2.2 AA |
| **L08 Pruebas de Mutación Real** | `mutmut` (`governance.py`, `scoring.py`, `rbac.py`, `versioning.py`) y `Stryker` (`web/stryker.conf.json`) | `make qa-mutation` | `MSI >= 80%` en ambos stacks |
| **L09 E2E Full-Stack mTLS + Patching Real + Syslog** | PG17 + Server + Web + Relay DMZ mTLS + `hostgrid-agent patch` + colector RFC 5424 + parcheo/rollback real `apt-get`/`dpkg` en Debian offline sin wrappers sintéticos (`scripts/test-patching-real-distros.sh`) | `make test-e2e-stack` / `make test-patching-real` | `0` errores, rollback real `2.0.0→1.0.0`, WORM íntegro |
| **L10 Rendimiento (k6)** | Prueba smoke (`tests/load/smoke.k6.js`) y carga concurrente de flota de 20 agentes / 250 paquetes con 2 workers + rate limit PG17 (`tests/load/fleet_ingestion.k6.js`) | `make qa-perf` / `make qa-perf-fleet` | `< 1%` errores HTTP, `> 99%` checks, `p95` dentro de presupuesto, WORM íntegro |
| **L11 Seguridad IaC, CVE, DAST y SBOM** | `Trivy` (`config` + `fs`), `OWASP ZAP` OpenAPI (`zap.yaml`), SBOM CycloneDX 1.5 exacto (`make sbom`) | `make scan-trivy` / `make qa-dast` / `make sbom` | `0` hallazgos `HIGH`/`CRITICAL` |
| **L12 Caos y Observabilidad RED** | `Prometheus` (`/metrics`, `/api/v1/ops/metrics`) + caos de red `Pumba` + verificación `up==1` y WORM | `make qa-chaos` | Recuperación total sin pérdida WORM |
| **L13 Arquitectura CALM & Certificación** | FINOS CALM (`architecture/hostgrid.calm.json`), Graphify AST (`graphify-out/`), `certify_task_completion.sh` y `certify_11x_gate` | `make qa-calm` / `make qa-ast` / `make certify` | `100%` compuertas bloqueantes en verde |

## Higiene Post-QA
- `make clean-cache` / `./scripts/limpieza.sh`: purga cachés técnicas de Nivel 1 preservando reportes legibles e imágenes Docker.
- `./scripts/actualizar-grafos-graphify.sh`: regenera `graphify-out/graph.json` y `GRAPH_REPORT.md` tras cambios de código.
