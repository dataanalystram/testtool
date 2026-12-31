# ADR-001: Core stack — PostgreSQL-first, Rust services

- Status: Accepted — confirmed by owner 2026-12-30 · Date: 2026-12-30

## Context
Directive §5 fixes a PostgreSQL-first, Rust-accelerated, cloud-portable stack and asks that
versions be pinned after checking compatibility and advisories. The owner's 28 Dec research
(MOTHER_E2E_ARCHITECTURE) reached the same shape and added that the database itself must enforce
tenant boundaries (ADR-005).

## Decision
- **PostgreSQL 18** is the system of record (PG17 supported as fallback: `axiom.new_id()` uses
  `uuidv7()` on 18, `gen_random_uuid()` on 17). PG18 is GA on Cloud SQL, RDS and Azure Flexible
  Server. **pgvector 0.8.7** for embeddings in the same database (tenant RLS applies to vectors).
- **Rust 1.101.0** (pinned in `rust-toolchain.toml`, MSRV 1.95), **Axum 0.8**, **Tokio 1.55**,
  **SQLx 0.9** (rustls + aws-lc-rs, no OpenSSL; `deny.toml` bans `openssl-sys`).
- Migrations are plain SQL in `migrations/`, run by the non-superuser `axiom_migrator`.
- Extensions are created only by the privileged bootstrap (`deployment/postgres/bootstrap.sql`)
  in a dedicated `extensions` schema.
- No graph database in M0: relationships live in PostgreSQL with tenant-composite keys; Neo4j or
  similar needs its own ADR with evidence (directive §5 "Neo4j decision").

## Consequences
- One transactional store keeps outbox, audit and business writes atomic (ADR-003).
- `chrono` is flagged unmaintained (RUSTSEC-2026-0543); a time-boxed ignore is recorded in
  `deny.toml` and migration to `jiff`/`time` is open issue OI-3.
- Exact versions: docs/TECH_STACK.md.

## Owner decision 2026-12-30 (owner, directive M0_1_M1 §1)
Confirmed: **Rust is the primary backend language** and **PostgreSQL is the authoritative database**.
TypeScript + React for frontends is recorded in [ADR-008](ADR-008-FRONTEND-TYPESCRIPT-REACT.md).
Neo4j stays optional and benchmark-gated ([ADR-010](ADR-010-GRAPH-STORE-NEO4J-OPTIONAL.md)).
SOC 2, ISO 27001, ISO 42001 and AIUC-1 *readiness* is a standing engineering requirement; no
certification is claimed (compliance/CONTROL_MATRIX.md is the evidence map).
