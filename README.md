# Axiom

[![ci-stage-a](https://github.com/dataanalystram/testtool/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dataanalystram/testtool/actions/workflows/ci.yml)
[![ci-stage-b-emulators](https://github.com/dataanalystram/testtool/actions/workflows/cloud-emulators.yml/badge.svg?branch=main)](https://github.com/dataanalystram/testtool/actions/workflows/cloud-emulators.yml)
[![frontend](https://github.com/dataanalystram/testtool/actions/workflows/frontend.yml/badge.svg?branch=main)](https://github.com/dataanalystram/testtool/actions/workflows/frontend.yml)

Enterprise ontology-driven intelligence and governed agentic execution platform.
PostgreSQL-first, Rust (Axum / Tokio / SQLx), Keycloak, row-level security, React + TypeScript,
multi-cloud BYOC (GCP first; AWS and Azure supported; Floci emulators for all cloud testing).

**Status (1 Jan 2027): the M0–M9 foundation is merged on `main` (`b902d46`) and green in CI;
the M10–M20 programme is starting.** Latest verified CI per workflow, with run links and
passed/failed/skipped counts: [PROGRESS.md](PROGRESS.md#verified-main-ci--b902d46-2027-01-01-int2).
What is left, per milestone: [docs/REMAINING_WORK.md](docs/REMAINING_WORK.md). Resume point for
the next session: [docs/SESSION_HANDOFF.md](docs/SESSION_HANDOFF.md).

## Status by area

Legend: **tested** = implemented and covered by tests that ran in CI on `main` · **partial** =
implemented in part, gaps listed · **planned** = not built · **blocked** = needs an external
decision or authorisation. Emulator results prove functional behaviour only, never IAM, key
custody or network isolation in a real cloud.

| Area | Status | What exists (crates / paths) | Main gaps |
|---|---|---|---|
| Tenancy, RLS, `bind_tenant`, pooled + silo | tested | `tenancy`, `migrations/`, `deployment/postgres` | — |
| Identity (Keycloak OIDC, MFA markings, session revocation, back-channel logout) | tested | `identity`, `api`, `deployment/keycloak` | Keycloak admin-event ingestion (M16) |
| Authorization (default-deny RBAC/ABAC, permits, agent delegation) | tested | `authorization`, `api` | — |
| Audit (hash-chained, tamper detection, checkpoints) | tested | `audit` | external anchoring (planned) |
| Events (transactional outbox, idempotency, relay) | tested | `events` | — |
| HTTP API `/api/v1` (RFC 9457 errors) | tested | `api`, `server` (axiom-server, axiom-worker) | list-runs, feed tags/notes, favourites, `/links`, connectors/ontology-schema routes used by mock views |
| Ontology engine (definitions, versions, impact, secure traversal) | tested | `ontology`, `ontology-store-pg` | temporal graph, scenario simulation, `ostore::link` hardening (M13) |
| Connectors (SDK + read-only REST/OpenAPI, CRM, CS, PostgreSQL, files) | partial | `connector-sdk`, `connectors-builtin`, `connectors/manifests` | materialisation into the ontology, mapping approvals, identity resolution (M10, PR #30) |
| Catalog and governance (assets, glossary, lineage, quality, access requests) | tested | `catalog`, `catalog-store-pg` | glossary list route; DQ monitoring from connectors (M10/M13) |
| Intelligence (deterministic metrics, insights, exposure use case) | partial | `intelligence`, `intelligence-store-pg` | metric values still `f64` in places; exact decimals (M13) |
| Agents (governed runtime, tools, drafts, approvals, kill switch, injection defences) | partial | `agents`, `agents-store-pg` | real model providers, run-list API, refusal codes, memory (M11) |
| Model gateway (routing, budgets, redaction, hash-only audit) | partial | `model-gateway` | hosted adapters are stubs (no live calls); local Ollama / llama.cpp adapters (M11) |
| Outcomes and value ledger (contracts, attribution, Home feed) | tested | `outcomes`, `outcomes-store-pg` | workflow declares outcome (M11/M12) |
| Automation (certified workflows, approvals, simulation, compensation) | tested | `automation`, `automation-store-pg` | — |
| Reconciliation, discovery, dry-run migration plans | partial | `reconcile`, `reconcile-store-pg` | execution, rollback, bulk (M12) |
| Continuous assurance (evidence ledger, 201-control readiness report) | tested | `assurance`, `tools/assurance`, `compliance/` | ledger unsigned until the owner sets the secret; 16 untested + 143 planned controls (M16). Readiness evidence only — **not a certification**. |
| Cloud adapters AWS / GCP / Azure | tested (emulators) | `cloud*`, `.github/workflows/cloud-emulators.yml` | Azure messaging uses a stub by default; real-cloud validation **blocked** (Stage C not authorised) |
| Deployment (images, Helm pooled/silo/BYOC, OpenTofu → Helm) | tested (CI smoke) | `deployment/`, `infrastructure/`, `deploy-m8.yml` | no production environment (M20) |
| Frontend (12 of 25 modules on real APIs; desktop + mobile e2e + axe) | partial | `apps/web`, `packages/ui` | 13 modules show "backend pending"; design system v2 in PR #28 (M14) |
| Commercial / tenant administration | planned | contract types only (`axiom-contracts` 0.3.0 `commercial`) | everything (M18) |
| Performance benchmarks | planned | — | M15 |
| Counsel items (AI Act class, breach wording, Data Act exit), Stage C cloud, branch protection, IP approval for public repo | blocked | `docs/integration/OUTSTANDING_DECISIONS.md` | owner / counsel decisions |

## Quick start

Requirements: Docker with Compose v2, the toolchain pinned in `rust-toolchain.toml` (Rust
1.101.0), `cargo-nextest`, Node 22 for `apps/web`, `openssl`, `curl`.

```bash
make dev             # PostgreSQL 18 + Keycloak 26.8.4 on 127.0.0.1 (random local passwords in deployment/compose/.env)
make test            # every Rust test against that stack (what Stage A runs)
make test-security   # tenancy / identity / audit / authorization attack suites
make test-cloud      # cloud contract suite: local adapters + Floci
make clean-test-environment
```

All targets: `make help`. Web app: `apps/web/README` / `apps/web/docs/`. End-to-end demo:
[docs/DEMO_E2E.md](docs/DEMO_E2E.md).

## Repository map

| Path | What |
|------|------|
| `crates/` | Rust workspace (35 crates): security core, API/server, ontology, connectors, catalog, intelligence, agents, model gateway, outcomes, automation, reconcile, assurance, cloud adapters, shared `contracts` |
| `migrations/` | sqlx migrations in reserved blocks ([register](docs/integration/MIGRATION_REGISTER.md)) |
| `apps/web`, `packages/ui` | React + TypeScript console; contract types generated from `crates/contracts/schema` |
| `connectors/manifests`, `fixtures/` | connector capability manifests; synthetic fixtures only |
| `deployment/`, `infrastructure/` | compose, Keycloak realm, Helm charts, OpenTofu modules |
| `compliance/`, `security/` | control matrix (201 controls), evidence map, threat models |
| `docs/` | [architecture](docs/ARCHITECTURE.md), [ADRs](docs/adr/), [integration registers](docs/integration/), [ops runbooks](docs/ops/), [milestones](docs/milestones/) |
| `.github/workflows/` | ci-stage-a, ci-stage-b-emulators, frontend, deploy-m8, integration-guards, dependency-review, gcp-sandbox (gated) |

## Rules this repository follows

- No test result, CI status or compliance claim is written down unless a run produced it;
  skipped is never counted as passed.
- No production deploy, real-cloud apply, real customer charge or spending without the owner's
  approval. External writes are disabled by default.
- Synthetic data only; no credentials, customer data or company/person names in the repository.
- Third-party actions pinned by commit SHA, images by digest, downloaded binaries by checksum.
- No history rewrite, no force-push to shared branches, no repository visibility change.
