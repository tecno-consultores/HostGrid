# 0001. Registrar Decisiones de Arquitectura y Gobernanza QA-11X

- **Fecha:** 2026-12-04
- **Estado:** Aceptado

## Contexto
HostGrid (`v0.1.0`, stacks: `go`, `fastapi`, `react-frontend`, `bash-scripts`) es un monorepo políglota de seguridad defensiva para flotas Linux *offline-first* y *air-gapped*. Adopta el estándar **QA-11X** en tier `enterprise` para garantizar trazabilidad arquitectónica, aislamiento total en Docker efímero (*Regla Cero*) y verificación reproducible antes de cada commit local.

## Decisión
1. Documentar decisiones arquitectónicas significativas mediante ADRs numerados en `docs/adr/`.
2. Mantener un modelo arquitectónico declarativo **FINOS CALM** en `architecture/hostgrid.calm.json` con controles verificables automáticamente.
3. Definir fronteras topológicas del Control Plane en `.agents/boundaries.json` y mantener el grafo AST en `graphify-out/graph.json`.
4. Consolidar la gobernanza en formato *Thin-Repo* (`AGENTS.md` + `.qa-11x.json`), evitando duplicar skills globales dentro del repositorio.

## Consecuencias
- Contexto arquitectónico persistente y verificable para desarrolladores y agentes IA.
- Validación automatizada de controles de seguridad, topología y pirámide QA en contenedores Docker efímeros sin contaminar el host.
