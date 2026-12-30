# Wigmore Axiom (internal name: Mother)

[![ci-stage-a](https://github.com/dataanalystram/testtool/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dataanalystram/testtool/actions/workflows/ci.yml)
[![ci-stage-b-emulators](https://github.com/dataanalystram/testtool/actions/workflows/cloud-emulators.yml/badge.svg?branch=main)](https://github.com/dataanalystram/testtool/actions/workflows/cloud-emulators.yml)

Enterprise ontology-driven intelligence and governed agentic execution platform.
PostgreSQL-first, Rust (Axum / Tokio / SQLx), Keycloak, row-level security, multi-cloud BYOC
(GCP first; AWS and Azure supported).

**Status (30 Dec 2026): milestone M0 (security foundations) in progress.** There is no API
service, UI, connector or agent runtime yet. What exists is the security core those will sit on,
and the CI that proves it. See [docs/BUILD_ROADMAP.md](docs/BUILD_ROADMAP.md) for the M0
acceptance criteria with real counts and run links, and the open issues.

## What works today (verified in CI)

| Area | Evidence |
|------|----------|
| Tenant isolation in PostgreSQL 18: RLS on every tenant table, tenant bound only by `axiom.bind_tenant(signed token)`; context-switch, pool-leak, silo and catalog suites | Stage A `test` job (real PG18) |
| OIDC token validation incl. alg-none / key confusion / tampering, and live Keycloak 26.8.4 tokens | Stage A `test` job (real Keycloak) |
| Hash-chained append-only audit with tamper / deletion detection | Stage A `test` job |
| Transactional outbox and idempotency keys with crash recovery | Stage A `test` job |
| Shared cloud contract suite: local adapters (Stage A) and AWS S3 / Secrets Manager / KMS / SQS against Floci AWS 2.7.0 (Stage B) | Stage A + Stage B |
| Supply chain: cargo audit, cargo deny, gitleaks, trivy, checkov, OpenTofu validate, SBOM | Stage A `supply-chain` job |

Emulator results are evidence of functional behaviour only, never of authorisation, key custody
or isolation in a real cloud ([docs/adr/MULTICLOUD_TESTING.md](docs/adr/MULTICLOUD_TESTING.md)).

## Quick start

Requirements: Docker with Compose v2, the toolchain pinned in `rust-toolchain.toml` (Rust
1.101.0), `cargo-nextest` 0.9.155, `openssl`, `curl`.

```bash
make dev             # PostgreSQL 18 + Keycloak 26.8.4 on 127.0.0.1 (random local passwords in deployment/compose/.env)
make test            # every Rust test against that stack (what Stage A runs)
make test-security   # tenancy / identity / audit / authorization attack suites
make test-cloud      # cloud contract suite: local adapters + Floci AWS
make clean-test-environment
```

All targets: `make help`. Compose profiles and their hardening:
[deployment/compose/compose.yaml](deployment/compose/compose.yaml).

## Repository map

| Path | What |
|------|------|
| `crates/` | Rust workspace: `config`, `identity`, `authorization`, `tenancy`, `audit`, `events`, `evidence`, `testkit`, `cloud` (traits + contract suite), `cloud-local`, `cloud-aws` |
| `migrations/`, `deployment/postgres/` | PostgreSQL schema, roles, RLS, `bind_tenant`, audit, outbox |
| `deployment/keycloak/` | Realm export used by CI and `make dev` |
| `infrastructure/` | OpenTofu modules (static checks only so far) and the emulator version lock |
| `docs/` | [Architecture](docs/ARCHITECTURE.md), [roadmap](docs/BUILD_ROADMAP.md), [tech stack](docs/TECH_STACK.md), [ADRs](docs/adr/), [BYOC](docs/BYOC_ARCHITECTURE.md), [cloud validation runbook](docs/CLOUD_VALIDATION_RUNBOOK.md) |
| `security/` | [Threat model](security/THREAT_MODEL.md), [data flow](security/DATA_FLOW.md), [tenant isolation](security/TENANT_ISOLATION.md), [agent security](security/AGENT_SECURITY.md), [cloud threat model](security/CLOUD_THREAT_MODEL.md) |
| `.github/workflows/` | Stage A (`ci.yml`) and Stage B (`cloud-emulators.yml`) |

## Rules this repository follows

- No test result, CI status or compliance claim is written down unless a run produced it.
- No production deploy, real-cloud apply or spending without the owner's approval.
- Third-party actions pinned by commit SHA, images by digest, downloaded binaries by checksum.
