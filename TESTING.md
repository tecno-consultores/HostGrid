# 🛡️ Estrategia y Cuadro de Pruebas (TESTING.md) — HostGrid (`v0.3.3`)

- **Tier QA-11X:** `enterprise`
- **Stacks cubiertos:** `go` (`agent/`, `relay/`, Go `1.27`), `fastapi` (`server/`), `react-frontend` (`web/`), `bash-scripts` (`scripts/`, `deploy/`, `tools-packaging/`, `agentless/`)
- **Regla Cero:** Toda ejecución de pruebas, linters, migraciones, compilaciones y escáneres corre exclusivamente en contenedores Docker efímeros sin root (`--rm --restart=no --security-opt=no-new-privileges:true`, serializados 1 contenedor activo a la vez).

---

## Matriz Completa de 14 Capas de Verificación (`Makefile`)

> **Invocación directa (`D-04`):** Todos los targets Docker se ejecutan directamente con GNU `make <target>` desde el host (sin montar `/var/run/docker.sock`); `scripts/make-in-docker.sh` solo envuelve targets puros sin Docker y falla cerrado si falta `make` en el host para targets que orquestan contenedores.

| Capa | Objetivo | Comando | Umbral / Compuerta |
| :--- | :--- | :--- | :--- |
| **L01 Estático & Estilo** | `gofmt`, `go vet`, `ruff`, `eslint --max-warnings 0`, `shellcheck -s sh/-s bash`, `lint_workflows.py`, `validate-compose` | `make qa-lint` | `0` errores/warnings |
| **L02 Tipado, CC y Secretos** | `mypy --strict`, `tsc --noEmit`, `golangci-lint` (`CC <= 5`), `scripts/verificar-secretos.sh` (incl. rechazo `.env* > 0600`) | `make qa-lint` | `CC <= 5`, `0` secretos |
| **L03 Unitarias, Cobertura y BATS** | `pytest` (`server/`), `go test` (`agent/`, `relay/`), `vitest` (`web/`), `bats` (`test/shell_scripts.bats`) + LCOV/Cobertura en `.agents/.cache/coverage/` | `make qa-unit` | `server >= 95%`, `web >= 95%` líneas/stmts/funcs/ramas, `0` fallos |
| **L04 Paridad PostgreSQL 17 / ORM** | Migraciones Alembic `0001`–`0009` (`background_jobs`, `webhook_outbox`, `rate_limit_hits` `UNLOGGED`), init `db-migrate` + rol `hostgrid_app` (`NOSUPERUSER NOBYPASSRLS`), lock `pg_advisory_lock`, trigger WORM `trg_audit_logs_worm_immutable`, cadena `HMAC-SHA256`, `pg_advisory_xact_lock`, cascadas FK | `make test-pg` / `make qa-parity` | `0` drift ORM vs DDL real PG17 |
| **L05 Contratos, AST y Huérfanos** | Salud topológica AST, cero vistas UI huérfanas, paridad ORM (`22/22`), paridad API ↔ UI (`73/73`), `verify_pg_migration_safety.py` y `verify_spec_conformance.py` | `make qa-contracts` | `0` violaciones, `0` huérfanos |
| **L06 BDD Caja Negra (Karate)** | Contratos HTTP autenticados, flujos nominales, jobs asíncronos, retención y `401`/`403`/`422` (`test/api_test.feature`, `test/ui_business_flow.feature`) | `make qa-bdd` | `100%` escenarios en verde |
| **L07 E2E Navegador Real + WCAG 2.2 AA** | **Playwright Chromium real** + `@axe-core/playwright` + `web/e2e/accessibility.e2e.ts` y specs funcionales (`auth-mfa-stig`, `fleet-host-detail`, `governance-patching`, `operations-telemetry-a11y`: MFA nativo `<dialog>` + QR offline, STIG lockout `401×3→423`, subida 45 MB Nginx `201`, `ScoreTrendChart` `getBBox()`, 4 descargas, geometría responsive) | `make qa-e2e-browser` | `100%` specs PASS, `0` violaciones WCAG 2.2 AA |
| **L08 Pruebas de Mutación Real** | `mutmut` sobre 7 motores puros (`governance.py`, `scoring.py`, `rbac.py`, `versioning.py`, `rate_limit.py`, `vault.py`, `ecosystems.py`; fail-closed ante `no_tests`/`not_checked`) y `Stryker` (`web/stryker.conf.json`, 11/35 archivos `>= 30%`) | `make qa-mutation` | `MSI >= 80%` en ambos stacks, `0` mutantes sin pruebas |
| **L09 E2E Full-Stack mTLS + Patching Real + Syslog** | PG17 + Server + Web + Relay DMZ mTLS + `hostgrid-agent patch` + colector RFC 5424 + parcheo/rollback real `apt-get`/`dpkg` en Debian offline sin wrappers sintéticos (`scripts/test-patching-real-distros.sh`) | `make test-e2e-stack` / `make test-patching-real` | `0` errores, rollback real `2.0.0→1.0.0`, WORM íntegro |
| **L10 Rendimiento (k6)** | Prueba smoke (`tests/load/smoke.k6.js`) y carga concurrente de flota de 20 agentes / 250 paquetes con 2 workers + rate limit PG17 (`tests/load/fleet_ingestion.k6.js`) | `make qa-perf` / `make qa-perf-fleet` | `< 1%` errores HTTP, `> 99%` checks, `p95` dentro de presupuesto, WORM íntegro |
| **L11 Seguridad IaC, CVE, DAST y SBOM** | `Trivy` (`config` + `fs`), `OWASP ZAP` OpenAPI (`zap.yaml`), SBOM CycloneDX 1.5 exacto (`make sbom`) | `make scan-trivy` / `make qa-dast` / `make sbom` | `0` hallazgos `HIGH`/`CRITICAL` |
| **L12 Caos y Observabilidad RED** | `Prometheus` (`/metrics`, `/api/v1/ops/metrics`) + caos de red socketless `chaos-proxy` (`UID 10001`, `read_only`, `cap_drop: [ALL]`, `0` `/var/run/docker.sock`) + verificación `up==1` y WORM | `make qa-chaos` | Recuperación total sin pérdida WORM |
| **L13 Arquitectura CALM & Certificación** | FINOS CALM (`architecture/hostgrid.calm.json`), Graphify AST (`graphify-out/`), `certify_task_completion.sh --strict` y `certify_11x_gate` | `make qa-calm` / `make qa-ast` / `make certify` | `100%` compuertas bloqueantes en verde |
| **L14 Evaluación MCP / LLM (Mode 1 `$0`), Property-Based y Fuzzing** | Compuerta determinista offline anti-tool-poisoning y caracteres BiDi sobre descriptores MCP (`server/tests/test_ola0_hardening_and_mcp_poisoning.py`, `server/tests/test_mcp_and_eol.py`), pruebas basadas en propiedades Hypothesis (`server/tests/test_property_based_l14.py`) y suites Go `Fuzz*` (`agent/`, `relay/`); sin inferencia LLM en runtime | `make qa-unit` (`server/`, `agent/`, `relay/`) | `N/A` LLM vivo (Mode 1 `$0` + Hypothesis + Go `Fuzz*` `100%` PASS) |

## Higiene Post-QA
- `make clean-cache` / `./scripts/limpieza.sh`: purga cachés técnicas de Nivel 1 preservando reportes legibles e imágenes Docker.
- `./scripts/actualizar-grafos-graphify.sh`: regenera `graphify-out/graph.json` y `GRAPH_REPORT.md` tras cambios de código.
