# Tenant isolation

Design decision: docs/adr/ADR-005-TENANCY-POOLED-AND-SILO.md. This page is the operational view:
the layers, what each test proves, and the residual risks.

## Layers (outermost first)

| # | Layer | Mechanism | Proved by |
|---|-------|-----------|-----------|
| 1 | Identity | Tenant comes only from the `axiom_tenant` claim of a validated OIDC access token (issuer, audience, algorithm allow-list, kid/kty match, exp/nbf, typ). A tenant id in a request body/header is never used. | `crates/identity/tests/token_validation.rs`, `keycloak_live.rs` |
| 2 | Routing | `TenantDb::route` sends a tenant to its pool; silo mode refuses unknown tenants before connecting. | `silo_mode.rs` SM-002 |
| 3 | Connection | Silo logins have CONNECT only on their own database; `axiom_runtime` group has none. | SM-003, SM-006, catalog SC-004 |
| 4 | Transaction binding | `axiom.bind_tenant(token)` — HMAC token, ≤ 5 min, single use, active tenant, one tenant per transaction; binding keyed by transaction id. | `context_switch_attack.rs` CS-001..015 |
| 5 | Row-level security | RLS ENABLE + FORCE, permissive isolation policy + RESTRICTIVE guard on every table, reading `axiom.current_tenant()` only. | `rls_attacks.rs` TI-001..013, catalog SC-001 |
| 6 | Referential | Tenant-composite primary and foreign keys: a row cannot reference another tenant's row. | TI-006, catalog SC-002 |
| 7 | Privilege | Runtime roles own nothing, cannot CREATE or use TEMP, cannot SET ROLE, are not SUPERUSER/BYPASSRLS; SECURITY DEFINER functions pin `search_path = pg_catalog, pg_temp`. | TI-007, TI-008, CS-008, CS-009, SC-003, SC-004 |
| 8 | Audit | Per-tenant hash-chained, append-only audit log; tenant taken from the binding, not a parameter. | `crates/audit/tests/audit_chain.rs` AU-001..008 |

## The 28 Dec 2026 attack, specifically

Attack: run `SELECT set_config('app.tenant_id', '<victim>', false)` (or `SET …`) as the
application role, then `SELECT * FROM <tenant table>`.

Now: the variable is accepted by PostgreSQL (custom GUCs are always settable) but no policy reads
it. CS-001 sets five plausible variable names, session and local, outside and inside a transaction
bound to another tenant; every case returns zero rows or only the bound tenant's rows. TI-010 and
PI-003 assert the same from the RLS and pooling suites.

## Residual risks

| Id | Risk | Severity | Mitigation / plan |
|----|------|----------|-------------------|
| R1 | Token replay after the binding transaction rolled back (nonce row rolls back too). Same tenant only, ≤ token TTL. | Low | Token is a bind parameter (CS-014). M1: record consumed nonces non-transactionally (e.g. a sequence-backed ring or an external store). |
| R2 | RCE in the API process can mint tokens with the in-memory key. | Medium | Secret manager, rotation (`axiom.install_binding_key`), per-silo keys, 60 s TTL. M1: audit every bind; consider a separate signing sidecar. |
| R3 | Superuser / cloud admin bypasses RLS. | Inherent | Cloud IAM, break-glass procedure, BYOC customer-held keys. |
| R4 | Statement and idle timeouts are role settings; a role setting can be overridden per session by the role itself (`SET statement_timeout`). | Low (DoS only) | M1: PgBouncer/proxy limits and connection caps per tenant. |
| R5 | PgBouncer transaction-mode check (PI-005) runs only when `AXIOM_TEST_PGBOUNCER_PORT` is set; not yet in CI. | — | Add a PgBouncer service to Stage A. |

## Operating rules

- Never add a policy that reads `current_setting(...)`. Catalog tests fail any SECURITY DEFINER
  function without a pinned search_path and any table without RLS + FORCE + a restrictive policy.
- New tenant tables: `tenant_id uuid NOT NULL DEFAULT axiom.current_tenant()`, composite PK/FKs,
  `SELECT axiom.apply_tenant_rls('<table>')`, grants to `axiom_runtime` only.
- Rotate the binding key: `SELECT axiom.install_binding_key('<new id>', <32+ random bytes>)` as the
  migrator, deploy the new key id to the API, then set `retired_at` on the old key.
