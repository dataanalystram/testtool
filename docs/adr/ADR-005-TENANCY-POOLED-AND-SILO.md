# ADR-005: Tenancy — pooled and silo modes behind one API, with a tamper-resistant tenant binding

- Status: Accepted — confirmed by owner 2026-12-30; binding protocol amended by ADR-007 (R1) 
- Date: 2026-12-30
- Supersedes: the session-variable tenant context used in the first M0 draft (commits up to 576753c)

## Context

Axiom stores ontology, documents, embeddings, jobs, agent memory and audit records for many
customer tenants. The directive requires that tenant isolation is enforced by the database, not by
application convention, and that some customers can buy a dedicated (silo) or customer-hosted
(BYOC) deployment.

The owner's 28 Dec 2026 research tested a shared-database design whose PostgreSQL RLS policies read a
**client-settable session variable** (`set_config('app.tenant_id', …)`). An attacker who could run
their own SQL as the application role (SQL injection, a compromised worker, a malicious agent tool)
simply set the variable to another tenant and read its rows. RLS was "on", but it trusted the
attacker's own input.

## Decision

1. **Tenant context is bound to the transaction by the database, never by a variable.**
   - RLS policies call `axiom.current_tenant()`, which looks up the tenant bound to the *current
     top-level transaction id* in `axiom.tenant_bindings`. GUCs are never consulted.
   - Only `axiom.bind_tenant(token)` (SECURITY DEFINER, `search_path = pg_catalog, pg_temp`) can
     insert a binding. The token is `v1.<tenant>.<exp>.<nonce>.<key id>.<HMAC-SHA256>`, minted by
     the API process (`axiom_tenancy::TenantBinder`) only after it has validated the caller's OIDC
     token. The HMAC key lives in the secret manager and in `axiom.binding_keys`, which the runtime
     role cannot read.
   - The database rejects (SQLSTATE 42501) malformed, forged, expired, over-long (> 5 min),
     replayed (nonce already used), unknown-key, unknown-tenant and non-active-tenant tokens, and a
     second bind in the same transaction (which also aborts the transaction).
   - A binding dies with its transaction id, so nothing leaks across pooled connections or
     PgBouncer transaction pooling. A transaction with no binding sees zero rows.
2. **Roles.** `axiom_runtime` is a NOLOGIN group holding all runtime grants and named in policies.
   It has **no CONNECT privilege anywhere**. Logins (`axiom_app` for pooled, one
   `axiom_silo_<id>` per silo) are members with `INHERIT TRUE, SET FALSE`, and each login gets
   CONNECT only on its own database. No platform role is SUPERUSER or BYPASSRLS.
3. **Two isolation modes behind one API** (`axiom_tenancy::TenantDb`):
   - **Pooled**: one database, many tenants, RLS + binding. Default for standard plans.
   - **Silo**: one database + one login + one binding key per tenant (ideally one instance or one
     cloud account/project/subscription). RLS and the binding protocol stay on inside the silo as
     defence in depth. Routing refuses a tenant the silo map does not serve before connecting.
   - **BYOC** is silo mode deployed in the customer's cloud (docs/BYOC_ARCHITECTURE.md).
   Application code is identical in both modes (proved by `silo_mode.rs` SM-001).

## Evidence (tests in `crates/tenancy/tests/`)

- `context_switch_attack.rs` CS-001..CS-015: the exact 28 Dec attack (set_config / SET of several
  tenant variable names, session and local, also inside a transaction bound to another tenant),
  forged / tampered / unknown-key / expired / over-long / replayed / malformed tokens, bind twice,
  direct reads/writes/TRUNCATE of the bindings table, reading or replacing the signing key,
  SECURITY DEFINER search_path hijack with shadow tables and functions planted in `pg_temp` and
  `public` (the database is deliberately weakened for this test), SET ROLE / SESSION AUTHORIZATION,
  savepoint rollback, suspended/unknown tenants, token not visible in `pg_stat_activity`.
- `silo_mode.rs` SM-001..SM-006: same code in both modes, routing refusal, cross-silo CONNECT
  denied, cross-silo tokens rejected, RLS still enforced inside a silo, login attributes.
- `rls_attacks.rs`, `pool_isolation.rs`, `catalog_conformance.rs`: cross-tenant DML, FK smuggling,
  vector search, agent memory, 400 interleaved pooled transactions, catalog rules for every table
  and every SECURITY DEFINER function.

## Residual risks (accepted for M0, tracked in security/TENANT_ISOLATION.md)

- **R1 — replay after rollback.** The nonce is recorded in the binding row, which rolls back with
  its transaction. A captured token can therefore bind again within its ≤ 60 s (max 5 min) window
  if the original transaction rolled back. It can only ever bind the tenant it was minted for, and
  the token is passed as a bind parameter (not visible in `pg_stat_activity`, CS-014).
- **R2 — the API process holds the HMAC key.** Remote code execution in the API process (not
  SQL injection) can mint tokens. Mitigations: key in secret manager, rotation via
  `install_binding_key`, per-silo keys, short TTL, audit of every bind is planned for M1.
- **R3 — superuser / cloud admin.** Database superusers and cloud administrators bypass RLS by
  design; this is covered by access control on the cloud account, not by the schema.

## Consequences

- Every query path must go through `TenantDb::begin` (or `TenantTx::begin`). There is no way to
  "just set the tenant".
- Cross-tenant jobs (outbox relay) use dedicated roles confined by grants (`axiom_relay`).
- Silo provisioning needs operator privileges (CREATE ROLE, CREATE DATABASE); see
  `axiom_testkit::TestDb::make_silo` for the exact statements.

## Owner decision 2026-12-30 (owner, directive M0_1_M1 §1)
Confirmed: pooled, silo and BYOC deployment models ([ADR-011](ADR-011-DEPLOYMENT-MODELS.md)).
The tenant-binding token protocol described above is **amended by [ADR-007](ADR-007-R1-TRANSACTION-BOUND-TENANT-TOKENS.md)**:
tokens are now bound to one transaction id and to the deployment/security scope (fixes R1,
replay after rollback). The binding is tamper-*resistant* for the runtime role; it is not a
substitute for protecting the binding key (secret manager, rotation, ADR-007).
