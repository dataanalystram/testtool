# Durable authorization state: permit ledger and approvals (M0.2, workstream A)

Status: implemented (PR #10). Code: `crates/authorization/src/durable.rs` (feature `pg`),
migration `20261231000008_durable_permits_and_approvals.sql`.

## Why

M0.1 kept the single-use permit ledger and the approval store in process memory. With more than
one API instance (or delayed execution by a job), an approval recorded on one instance was unknown
to the others, and single use held only per process.

## Design

| Concern | Mechanism |
|---|---|
| Single use across instances | `axiom.permit_redemptions` PRIMARY KEY `permit_id`; `Enforcer::redeem_durable` calls `axiom.consume_permit()` inside the business transaction. Concurrent redemptions serialise on the key; exactly one commits, the rest get `AlreadyRedeemed`. |
| Atomicity | The ledger row commits or rolls back with the operation. A rolled-back operation did not happen, so its permit stays usable until its TTL (60 s). |
| Principal binding | `consume_permit` refuses (42501) unless the permit's principal equals the transaction's bound principal (`axiom.bind_principal`). |
| Approvals shared | `axiom.authz_approvals`, read with RLS (tenant-scoped). `check_durable` / `redeem_durable` resolve `approval_ref` there; revocation (`revoke_approval_durable`) is seen by every instance at the next check or redemption (sensitive operations always revalidate). |
| Approval integrity | Written only by `axiom.record_authz_approval()`: approver = bound principal, must be human + MFA + capability `authz.approve` (granted by the API only after an `Approve` permit was checked), never the requester (also a table CHECK), lifetime 1 s..24 h. No runtime INSERT/UPDATE/DELETE; no DELETE at all (trigger). |
| Sealed permits | `Permit::seal()` / `Enforcer::unseal()` move a permit between instances or to a job. MAC under a key shared by the deployment (`Enforcer::with_key`, from the secret manager); still bound to one operation and expiring; single use only via `redeem_durable`. |
| Failure | Store errors fail closed (`StoreUnavailable`). |

Use of the durable path: mutations and approval-gated or sealed permits use `redeem_durable`
(the API's entity creation does). In-request, non-sensitive reads may keep the in-process ledger
(the permit never leaves the process). The in-process ledger is still consulted first by
`redeem_durable` as a cheap duplicate check.

Retention: ledger rows are append-only; a purge of rows past `expires_at` is a migrator-run
maintenance task (open item, not needed for correctness).

## Tests (real PostgreSQL, `crates/authorization/tests/durable_store.rs`)

* DUR-001: 25 rounds × 6 concurrent instances (own pools) redeem one sealed permit: exactly one wins.
* DUR-002: rollback leaves the permit usable; after commit every instance gets `AlreadyRedeemed`;
  ledger rows invisible to another tenant.
* DUR-003: runtime INSERT refused; `consume_permit` for another principal refused.
* APR-001..003: approval recorded on instance A authorises on instance B; revocation on A defeats a
  permit issued on B earlier; cross-tenant invisible; self-approval, missing capability, direct
  INSERT/UPDATE refused by the database.
