# ADR-007: Transaction-bound, scope-bound tenant-binding tokens (fixes R1)

- Status: Accepted (M0.1) · Date: 2026-12-30
- Amends: [ADR-005](ADR-005-TENANCY-POOLED-AND-SILO.md) · Migration: `migrations/20261231000005_r1_transaction_bound_binding.sql`

## Context
R1 (M0 review): `axiom.bind_tenant()` recorded the token nonce inside the business transaction.
Rolling back (fully, to a savepoint taken before the bind, or by killing the backend) erased the
nonce, so the same token could bind again until it expired (up to 5 minutes). The owner required
that token consumption cannot be reversed by a business rollback, **without adding an unrestricted
privileged database role**, while keeping PgBouncer transaction pooling, pooled and silo modes.

## Options evaluated
| Option | Privilege added | PgBouncer transaction mode | Verdict |
|---|---|---|---|
| A. `dblink` autonomous write of the nonce from inside `bind_tenant` | a second LOGIN role + its password stored in a user mapping; password-authenticated loopback connection from inside the DB; `dblink` extension | works (direct server connection) | rejected: stored credential, larger attack surface, extension dependency on every managed PG |
| B. Separate pre-bind "consume" step committed in its own transaction, bind requires a consumed record tied to backend pid | none | **breaks**: the consume transaction and the business transaction may run on different server sessions | rejected |
| C. **Token names the transaction id it may bind** (`pg_current_xact_id()`, 64-bit, never reused) | **none** | works (one transaction) | **chosen** |

Option C makes consumption irreversible by construction: nothing has to survive the rollback,
because the only transaction that can accept the token is gone forever once it ends.

## Decision
Token v2: `v2.<tenant>.<exp>.<nonce>.<xact>.<deployment>.<isolation>.<database>.<role>.<key id>.<hmac>`,
HMAC-SHA256 over the first ten fields. `bind_tenant` checks, in order: format; expiry (<= 5 min);
key (unretired); MAC (digest-compared); **scope** = `axiom.deployment_identity` (deployment id +
isolation mode), `current_database()`, `session_user`; **transaction** = `pg_current_xact_id()`;
one binding per transaction; active tenant. Rust: `TenantTx::begin` begins, reads the xid, mints,
binds — two round trips inside one transaction, so PgBouncer transaction mode is unaffected.

### Lifetimes (explicit semantics)
- The **token** must be unexpired *at bind time* (default TTL 60 s, max 5 min).
- The **binding** lasts until the transaction ends **or** `max_binding_seconds` after binding
  (default 300 s, `axiom.configure_deployment`), whichever is first. After the cap,
  `axiom.current_tenant()` returns NULL in the still-open transaction: reads see 0 rows and writes
  fail (fail closed). Token expiry *during* a transaction does not end the binding.
- Same-transaction re-bind after `ROLLBACK TO SAVEPOINT` is possible only with the token minted
  for that same transaction (same tenant, same authenticated context); it can never bind any other
  transaction. Recorded in R1-002.

### Key rotation
`axiom.install_binding_key` adds/rotates, `axiom.retire_binding_key` retires; both are owner/admin
only. Overlap (two active keys) is supported; a retired key's tokens fail immediately.

## Evidence
`crates/tenancy/tests/r1_replay.rs` (R1-001 full rollback, R1-002 savepoint, R1-003 48 concurrent
replays, R1-004 backend killed before/after bind, R1-005 scope, R1-006 lifetimes, R1-007 key
rotation, R1-008 identity owner-only), `context_switch_attack.rs` (CS-001..015 on v2 tokens),
`silo_mode.rs` SM-004, `pool_isolation.rs` PI-005 (PgBouncer transaction mode, required in CI).

## Consequences
- v1 tokens are rejected after migration 000005 (no compatibility window needed pre-production).
- Each tenant transaction costs one extra round trip (`SELECT pg_current_xact_id()`), and assigns
  an xid even to read-only transactions (xid consumption; monitored with the usual wraparound
  alerts).
- The binding key remains the root of trust; it lives in the secret manager and never in the DB
  for the runtime role (CS-007).
