# 🛡️ Estrategia y Cuadro de Pruebas (TESTING.md) — HostGrid (`v0.1.0`)

- **Tier QA-11X:** `enterprise`
- **Stacks cubiertos:** `go` (`agent/`, `relay/`), `fastapi` (`server/`), `react-frontend` (`web/`), `bash-scripts` (`scripts/`, `deploy/`, `tools-packaging/`, `agentless/`)
- **Regla Cero:** Toda ejecución de pruebas, linters, migraciones, compilaciones y escáneres corre exclusivamente en contenedores Docker efímeros sin root (`--rm --restart=no --security-opt=no-new-privileges:true`, serializados `QA_MAX_CONCURRENT_CONTAINERS=1`).

---

## Matriz de Comandos de Verificación (`Makefile` / `./scripts/make-in-docker.sh`)

| Capa | Objetivo | Comando | Umbral / Compuerta |
| :--- | :--- | :--- | :--- |
| **L1–L2 Estático / Tipos / CC** | `gofmt`, `go vet`, `ruff`, `mypy --strict`, `tsc --noEmit`, `eslint --max-warnings 0`, `shellcheck -s sh`, `verificar-secretos.sh` | `make qa-lint` | `0` errores/warnings, `CC <= 5`, `0` secretos |
| **L3 Unitarias + Cobertura** | `pytest` (`server/`), `go test` (`agent/`, `relay/`), `vitest` (`web/`), `bats` (scripts shell) | `make qa-unit` | `server >= 95%` ramas/líneas, `0` fallos |
| **L4 Paridad PostgreSQL 17 / ORM** | Migraciones Alembic `0001`–`0005`, concurrencia WORM `pg_advisory_xact_lock`, paridad ORM | `make test-pg` / `make qa-parity` | `0` drift ORM vs DDL real PG17 |
| **L5 Contratos & Huérfanos** | Paridad API ↔ Frontend y validación de esquemas estrictos | `make qa-orphans` / `make qa-contracts` | `0` endpoints/vistas huérfanas |
| **L6–L7 BDD (Karate Labs)** | Contratos caja negra API (`test/api_test.feature`) | `make qa-bdd` | `100%` escenarios nominales y 401/403/422 |
| **L8 Mutación** | `mutmut` (`server/`) y `Stryker` (`web/stryker.conf.json`) | `make qa-mutation` | `MSI >= 80%` |
| **L9–L10 E2E TLS 1.3/mTLS y Carga** | Stack completo PG17+Server+Web+Relay+Agent y carga `k6`/`Locust` | `make test-e2e-stack` / `make qa-perf` | `0` errores mTLS, p95 dentro de presupuesto |
| **L11 Seguridad IaC / DAST / SBOM** | `Trivy` (`config` + `fs`), `OWASP ZAP` (`zap.yaml`), CycloneDX 1.5 | `make scan-trivy` / `make qa-dast` / `make sbom` | `0` hallazgos `HIGH`/`CRITICAL` |
| **L12 Caos & Observabilidad RED** | `Prometheus` (`/metrics`, `/api/v1/ops/metrics`) + `Pumba` (`docker-compose.qa.yml`) | `make qa-chaos` | Recuperación sin pérdida de cadena WORM |
| **Arquitectura & Certificación** | FINOS CALM (`architecture/hostgrid.calm.json`), Graphify AST, `certify_task_completion.sh` | `make certify` | `100%` compuertas bloqueantes en verde |

## Higiene Post-QA
- `make clean-cache` / `./scripts/limpieza.sh`: purga cachés técnicas de Nivel 1 preservando reportes legibles e imágenes Docker.
- `./scripts/actualizar-grafos-graphify.sh`: regenera `graphify-out/graph.json` y `GRAPH_REPORT.md` tras cambios de código.
